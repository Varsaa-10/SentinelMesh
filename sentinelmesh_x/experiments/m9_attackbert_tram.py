"""M9: Secondary comparison baselines (ATTACK-BERT and CTID TRAM) on the 140 lab test alerts.

Follows sentinelmesh_x/experiments/m8_dense_and_external.py on Track A (raw, title_raw, rewrite;
auto KB) and Track B (indep; mitre KB) using the same 140 lab test alerts, technique corpus
(corpus_full), metrics, and 2-way cluster bootstrap intervals. Does NOT touch E1-E3 captures.

Methods evaluated:
- attack_bert: basel/ATTACK-BERT over corpus_full (plain encoding at max_seq_length)
- attack_bert_windowed: basel/ATTACK-BERT with m8 dense_windowed document chunking/averaging
- tram: CTID TRAM windowed subsequence scoring (n=13, stride=5, max over subsequences)
- tram_whole_input: CTID TRAM single whole-input forward pass (reference)

Output: results_x_v4/m9_attackbert_tram_lab.json
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence, Tuple, TypeVar

import numpy as np
from sentence_transformers import SentenceTransformer

_EXP_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EXP_DIR.parents[1]
for _path in (str(_EXP_DIR), str(_REPO_ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from m1_common import *  # noqa: E402
from sentinelmesh_x.baselines.attack_bert import (  # noqa: E402
    DEFAULT_ATTACK_BERT_DIR,
    AttackBertRetriever,
    dense_window_params,
)
from sentinelmesh_x.baselines.match import (  # noqa: E402
    match_rank,
    parent_technique,
    study_techniques,
    technique_coverage,
)
from sentinelmesh_x.baselines.tram import CLASSES, TramClassifier  # noqa: E402
from stats import cluster_bootstrap, paired_report  # noqa: E402
from tools.fetch_baseline_models import MANIFEST_PATH, verify_manifest  # noqa: E402

T = TypeVar("T")


def _timed_per_unique_query(
    queries: Sequence[str],
    fn: Callable[[str], T],
) -> Tuple[List[T], List[float]]:
    """Evaluate unique queries cleanly once each while preserving exact 140-item order & latency."""
    out_cache: Dict[str, T] = {}
    lat_cache: Dict[str, float] = {}
    for q in queries:
        if q not in out_cache:
            t0 = time.perf_counter()
            out_cache[q] = fn(q)
            lat_cache[q] = time.perf_counter() - t0
    return [out_cache[q] for q in queries], [lat_cache[q] for q in queries]


def _eval_tram_view(
    ranked_lists: Sequence[Sequence[str]],
    latencies: Sequence[float],
    eval_indices: Sequence[int],
    all_rows: Sequence[Dict[str, Any]],
    level: str,
) -> Tuple[Dict[str, Any], np.ndarray]:
    eval_rows = [all_rows[i] for i in eval_indices]
    ranks: List[int] = []
    preds: List[str] = []
    truths: List[str] = []
    for i in eval_indices:
        ranked = ranked_lists[i]
        truth = all_rows[i]["truth"]
        ranks.append(match_rank(ranked, truth, level=level))
        if level == "parent":
            preds.append(parent_technique(ranked[0]))
            truths.append(parent_technique(truth))
        else:
            preds.append(ranked[0])
            truths.append(truth)
    hits = np.array([k == 1 for k in ranks], float)
    lo, hi = cluster_bootstrap(hits, eval_rows, b=1000)
    med_ms = 1000.0 * float(np.median([latencies[i] for i in eval_indices]))
    metrics = metrics_from_ranks(ranks, preds, truths)
    return (
        {
            **metrics,
            "P@1_ci95_cluster": [lo, hi],
            "median_query_ms": med_ms,
        },
        hits.astype(int),
    )


def _tram_diagnostic(
    version: str,
    track: str,
    form: str,
    queries: Sequence[str],
    ranked_pair_lists: Sequence[Sequence[Tuple[str, float]]],
    example_specs: Sequence[Tuple[str, int, Dict[str, Any]]],
) -> Dict[str, Any]:
    distinct_top5 = len({tuple(tech for tech, _ in pairs[:5]) for pairs in ranked_pair_lists})
    examples = {}
    for tech_label, idx, row in example_specs:
        examples[tech_label] = {
            "run": row["run"],
            "slot": row["slot"],
            "scenario": row["scenario"],
            "truth": row["truth"],
            "query": queries[idx],
            "top3": [
                {"technique": tech, "score": round(float(score), 6)}
                for tech, score in ranked_pair_lists[idx][:3]
            ],
        }
    return {
        "version": version,
        "track": track,
        "form": form,
        "distinct_top5_over_140": distinct_top5,
        "examples": examples,
    }


def main() -> int:
    t0 = time.time()
    out_dir = ROOT / "results_x_v4"
    out_dir.mkdir(exist_ok=True)

    manifest = verify_manifest(MANIFEST_PATH)

    S = alert_sets()
    [attach_trackb(S[k]) for k in S]
    test = S["test"]
    runs = sorted({r["run"] for r in test})

    study_cov = technique_coverage(study_techniques(), CLASSES)
    lab_cov = technique_coverage(sorted({r["truth"] for r in test}), CLASSES)

    exact_set = set(CLASSES)
    parent_set = {parent_technique(c) for c in CLASSES}
    exact_cov_idx = [i for i, r in enumerate(test) if r["truth"] in exact_set]
    parent_cov_idx = [i for i, r in enumerate(test) if parent_technique(r["truth"]) in parent_set]
    all_idx = list(range(len(test)))

    example_specs = [
        (label, idx, test[idx])
        for label in ("T1110", "T1190", "T1070")
        for idx in [next(i for i, r in enumerate(test) if r["truth"] == label)]
    ]

    tram = TramClassifier(max_length=512)
    shared_ab_model = SentenceTransformer(
        str(DEFAULT_ATTACK_BERT_DIR), device="cpu", local_files_only=True
    )
    ab_by_cond: Dict[Tuple[str, bool], AttackBertRetriever] = {}
    corpus_ids_by_cond: Dict[str, List[str]] = {}
    for cond in ("auto", "mitre"):
        recs = make_records(build_raw_condition("corpus_full", cond), use_mitre_sigs=True)
        ids = [r.id for r in recs]
        texts = [r.text for r in recs]
        corpus_ids_by_cond[cond] = ids
        ab_by_cond[(cond, False)] = AttackBertRetriever(
            texts, ids, device="cpu", windowed=False, model=shared_ab_model
        )
        ab_by_cond[(cond, True)] = AttackBertRetriever(
            texts, ids, device="cpu", windowed=True, model=shared_ab_model
        )

    ab_fc = manifest["functional_checks"]["attack_bert"]
    ab_probe_cos = ab_by_cond[("auto", False)].cosine(ab_fc["sentence_a"], ab_fc["sentence_b"])
    assert abs(ab_probe_cos - ab_fc["cosine"]) < 1e-4, (ab_probe_cos, ab_fc["cosine"])

    win_params = dense_window_params()
    results: Dict[str, Any] = {
        "models_manifest": {
            "attack_bert": {
                "repo": manifest["models"]["attack-bert"]["repo"],
                "revision": manifest["models"]["attack-bert"]["revision"],
                "max_seq_length": ab_by_cond[("auto", False)].max_seq_length,
                "window_params": win_params,
                "functional_check_cosine": round(ab_probe_cos, 6),
                "pytorch_model_sha256": manifest["models"]["attack-bert"]["files"]["pytorch_model.bin"]["sha256"],
            },
            "tram": {
                "source_url": manifest["models"]["tram-multi-label"]["source_url"],
                "revision": manifest["models"]["tram-multi-label"]["revision"],
                "classes_source_commit": manifest["models"]["tram-multi-label"]["classes_source_commit"],
                "tokenizer_repo": manifest["models"]["scibert-tokenizer"]["repo"],
                "tokenizer_revision": manifest["models"]["scibert-tokenizer"]["revision"],
                "max_length": tram.max_length,
                "window_n": tram.window_n,
                "window_stride": tram.window_stride,
                "num_classes": len(CLASSES),
                "pytorch_model_sha256": manifest["models"]["tram-multi-label"]["files"]["pytorch_model.bin"]["sha256"],
            },
        },
        "tram_coverage_25_study_techniques": study_cov,
        "tram_coverage_8_lab_test_techniques": lab_cov,
        "n_test_alerts": len(test),
        "n_captures": len(runs),
        "n_tram_covered_exact": len(exact_cov_idx),
        "n_tram_covered_parent": len(parent_cov_idx),
        "rows": [],
        "paired_vs_bm25": [],
        "diagnostics": [],
    }

    settings = [
        ("A", "raw", "auto"),
        ("A", "title_raw", "auto"),
        ("A", "rewrite", "auto"),
        ("B", "indep", "mitre"),
    ]

    for track, form, cond in settings:
        ids = corpus_ids_by_cond[cond]
        if track == "B":
            ix = make_index_B("corpus_full")
            qs = [r["qB"] for r in test]
        else:
            ix = make_index("corpus_full", cond)
            qs = [r["queries"][form] for r in test]

        bm_ranks = [
            rank_of_truth([ids[i] for i in np.argsort(-ix.bm.scores(q))], r["truth"], "corpus_full")
            for q, r in zip(qs, test)
        ]
        bm_hits = np.array([k == 1 for k in bm_ranks], int)

        # 1. ATTACK-BERT (plain and windowed)
        for ab_name, windowed in (("attack_bert", False), ("attack_bert_windowed", True)):
            ab = ab_by_cond[(cond, windowed)]
            ab_orders, ab_lat = _timed_per_unique_query(qs, ab.rank)
            ab_rk = [rank_of_truth(order, r["truth"], "corpus_full") for order, r in zip(ab_orders, test)]
            ab_pr = [order[0] for order in ab_orders]
            ab_hits = np.array([k == 1 for k in ab_rk], float)
            ab_lo, ab_hi = cluster_bootstrap(ab_hits, test, b=1000)
            results["rows"].append(
                {
                    "track": track,
                    "form": form,
                    "kb": cond,
                    "method": ab_name,
                    "match_level": "exact",
                    "scope": "all",
                    **metrics_from_ranks(ab_rk, ab_pr, [r["truth"] for r in test]),
                    "P@1_ci95_cluster": [ab_lo, ab_hi],
                    "median_query_ms": 1000.0 * float(np.median(ab_lat)),
                }
            )
            results["paired_vs_bm25"].append(
                {
                    "track": track,
                    "form": form,
                    "A": ab_name,
                    "B": "bm25",
                    "match_level": "exact",
                    **paired_report(ab_hits.astype(int), bm_hits, test),
                }
            )

        # 2. TRAM (windowed = main "tram"; whole-input reference = "tram_whole_input")
        for tram_name, tram_windowed in (("tram", True), ("tram_whole_input", False)):
            pair_lists, tram_lat = _timed_per_unique_query(
                qs, lambda q, w=tram_windowed: tram.rank(q, windowed=w)
            )
            tram_ranked = [[tech for tech, _score in pairs] for pairs in pair_lists]
            results["diagnostics"].append(
                _tram_diagnostic(tram_name, track, form, qs, pair_lists, example_specs)
            )

            for level, cov_idx in (("exact", exact_cov_idx), ("parent", parent_cov_idx)):
                for scope, idx_list in (("all", all_idx), ("covered", cov_idx)):
                    metrics, tram_hits = _eval_tram_view(
                        tram_ranked, tram_lat, idx_list, test, level
                    )
                    results["rows"].append(
                        {
                            "track": track,
                            "form": form,
                            "kb": cond,
                            "method": f"{tram_name}_{level}_{scope}",
                            "base_method": tram_name,
                            "match_level": level,
                            "scope": scope,
                            **metrics,
                        }
                    )
                    if scope == "all":
                        results["paired_vs_bm25"].append(
                            {
                                "track": track,
                                "form": form,
                                "A": f"{tram_name}_{level}_all",
                                "B": "bm25",
                                "match_level": level,
                                **paired_report(tram_hits, bm_hits, test),
                            }
                        )

        summary = {
            r["method"]: round(r["P@1"], 3)
            for r in results["rows"]
            if r["track"] == track and r["form"] == form and r["scope"] == "all"
        }
        print(track, form, summary, round(time.time() - t0, 1), "s", flush=True)

    out_path = out_dir / "m9_attackbert_tram_lab.json"
    out_path.write_text(json.dumps(results, indent=1, default=str) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(results['rows'])} rows) in {time.time() - t0:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
