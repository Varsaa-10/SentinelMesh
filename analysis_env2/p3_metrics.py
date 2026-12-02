"""P3 retrieval benchmark and cross-environment analyses (ENV2 A8b-2).

Evaluates Track A (detector-aware: raw [primary], title_raw, rewrite [S1-S10 only])
with K_ALL (main, 91 non-empty-technique rules) and K_DESIGNATED (sensitivity, 28 rules),
plus Track B (detector-independent: indep query, MITRE corpus without field channel)
across PRIMARY (main, n=834) and SECONDARY (sensitivity, n=1431) attack alert sets.
"""

from __future__ import annotations

import json
import math
import os
import pickle
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, TypeVar

import numpy as np
import torch
from sentence_transformers import SentenceTransformer

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from eval.alert_query import QUERY_FORMS  # noqa: E402
from sentinelmesh_x.baselines.attack_bert import (  # noqa: E402
    DEFAULT_ATTACK_BERT_DIR,
    _EMBED_CACHE as AB_EMBED_CACHE,
    AttackBertRetriever,
)
from sentinelmesh_x.baselines.match import (  # noqa: E402
    match_rank,
    parent_technique,
    technique_coverage,
)
from sentinelmesh_x.baselines.tram import (  # noqa: E402
    CLASSES as TRAM_CLASSES,
    TramClassifier,
    create_subsequences,
)
from sentinelmesh_x.data import clean_record, load_corpus  # noqa: E402
from sentinelmesh_x.knowledge_gen import DetectorKnowledge  # noqa: E402
from sentinelmesh_x.retrieval import (  # noqa: E402
    DAHRConfig,
    KBIndex,
    make_records,
    rank_bm25,
    rank_dahr,
)
from tools.fetch_baseline_models import MANIFEST_PATH, verify_manifest  # noqa: E402

from analysis_env2.dataset import LoadedDataset, load_dataset
from analysis_env2.kb_builder import build_knowledge_sets, make_index_from_knowledge
from analysis_env2.p3_rows import ENVS, build_p3_rows
from analysis_env2.secondary_rules import build_secondary_knowledge_sets
from analysis_env2.stats_utils import (
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    exact_mcnemar,
    holm_bonferroni,
    two_way_cluster_bootstrap_matrix,
)

T = TypeVar("T")

CORPUS_NAME = "corpus_full"
PRIMARY_TRACK_A_FORM = "raw"
TRACK_A_FORMS: Tuple[str, ...] = tuple(QUERY_FORMS)  # ("raw", "title_raw", "rewrite")
S1_TO_S10_SET = {f"S{i}" for i in range(1, 11)}
BRACKET_NA_FLAG = "indexed_field_rendered_with_bracket_suffix"
NORMALIZER_MISMATCH_FLAG = "normalizer_rewrote_non_s1_s10_alert"

METRIC_NAMES: Tuple[str, ...] = ("P@1", "R@3", "R@5", "MRR", "nDCG@5")
ALL_SCENARIOS: Tuple[str, ...] = tuple(f"S{i}" for i in range(1, 30))

MINILM_CHECKSUMS: Dict[str, Tuple[str, str]] = {
    "model.onnx": (
        "onnx/model.onnx",
        "759c3cd2b7fe7e93933ad23c4c9181b7396442a2ed746ec7c1d46192c469c46e",
    ),
    "tokenizer.json": (
        "tokenizer.json",
        "da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0",
    ),
}

TRACK_A_TUNED_JSON = REPO_ROOT / "results_x" / "dahr_tuned.json"
TRACK_B_TUNED_JSON = REPO_ROOT / "results_x_v2" / "tuning_nested.json"


def _file_sha256(path: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def check_minilm_onnx_available(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Check whether the checksummed all-MiniLM-L6-v2 ONNX model is present and verified."""
    env_dir = os.environ.get("SENTINELMESH_MINILM_ONNX")
    if env_dir:
        model_dir = Path(env_dir)
        ok = True
        details: Dict[str, Any] = {}
        for label, (rel, expected) in MINILM_CHECKSUMS.items():
            fpath = model_dir / rel
            if not fpath.exists():
                ok = False
                details[label] = {"exists": False, "path": str(fpath)}
            else:
                actual = _file_sha256(fpath)
                matched = actual == expected
                if not matched:
                    ok = False
                details[label] = {"exists": True, "matched": matched, "sha256": actual}
        if ok:
            return {"available": True, "path": str(model_dir), "checks": details}
        return {
            "available": False,
            "path": str(model_dir),
            "reason": "SENTINELMESH_MINILM_ONNX is set but checksum verification failed.",
            "checks": details,
        }

    # Check if any model.onnx exists in repo/models as extra safety
    repo_onnx = sorted(str(p.relative_to(repo_root)) for p in repo_root.rglob("model.onnx"))
    return {
        "available": False,
        "reason": (
            "SENTINELMESH_MINILM_ONNX is unset and no checksummed MiniLM ONNX model files "
            "(onnx/model.onnx, tokenizer.json) exist in repository."
        ),
        "repo_model_onnx_files": repo_onnx,
        "skipped_methods": ["dense", "dense_windowed", "hybrid_bm25_dense"],
    }


def load_frozen_dahr_configs(repo_root: Path = REPO_ROOT) -> Dict[str, DAHRConfig]:
    """Load the frozen Track A and Track B DAHR configurations unchanged from development tuning."""
    track_a_raw = json.loads((repo_root / "results_x" / "dahr_tuned.json").read_text(encoding="utf-8"))["best"]
    track_b_raw = json.loads((repo_root / "results_x_v2" / "tuning_nested.json").read_text(encoding="utf-8"))[
        "B"
    ]["final_config_all_dev"]
    return {
        "track_a": DAHRConfig(**track_a_raw),
        "track_b": DAHRConfig(**track_b_raw),
    }


def make_track_b_index(corpus: str = CORPUS_NAME) -> KBIndex:
    """Build Track B KB index ('mitre' without FieldChannel), matching m1_common.make_index_B."""
    raw = [clean_record(r) for r in load_corpus(corpus)]
    recs = make_records(raw, use_mitre_sigs=True)
    return KBIndex(recs, dks=None)


def metric_matrix_from_ranks(ranks: Sequence[int]) -> np.ndarray:
    """Convert 1-based truth ranks into an `(n, 5)` matrix `[P@1, R@3, R@5, MRR, nDCG@5]`."""
    r = np.asarray(ranks, dtype=np.float64)
    mat = np.zeros((len(r), 5), dtype=np.float64)
    if len(r) == 0:
        return mat
    mat[:, 0] = (r == 1).astype(np.float64)
    mat[:, 1] = (r <= 3).astype(np.float64)
    mat[:, 2] = (r <= 5).astype(np.float64)
    mat[:, 3] = 1.0 / r
    mat[:, 4] = np.where(r <= 5, 1.0 / np.log2(r + 1.0), 0.0)
    return mat


def rank_of_exact_truth(ranked_ids: Sequence[str], truth: str) -> int:
    """Return 1-based exact match rank of `truth` in `ranked_ids` (matching corpus_full `correct`)."""
    try:
        return list(ranked_ids).index(truth) + 1
    except ValueError:
        return len(ranked_ids) + 1


def summarize_ranks_with_bootstrap(
    ranks: Sequence[int],
    rows: Sequence[Mapping[str, Any]],
    scope_env: str,
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Compute `[P@1, R@3, R@5, MRR, nDCG@5]` plus 95% two-way cluster bootstrap CIs."""
    mat = metric_matrix_from_ranks(ranks)
    if scope_env == "POOLED":
        cluster_a = [r["env"] for r in rows]
        cluster_b = [r["scenario"] for r in rows]
        boot_mode = "two_way_env_x_scenario"
    else:
        cluster_a = [r["capture"] for r in rows]
        cluster_b = [r["scenario"] for r in rows]
        boot_mode = "two_way_capture_x_scenario"

    boot = two_way_cluster_bootstrap_matrix(mat, cluster_a, cluster_b, seed=seed, draws=draws)
    out: Dict[str, Any] = {
        "n": int(len(ranks)),
        "bootstrap_mode": boot_mode,
        "n_cluster_a": boot["n_cluster_a"],
        "n_cluster_b": boot["n_cluster_b"],
        "draws": boot["draws"],
        "seed": boot["seed"],
    }
    for col_idx, m_name in enumerate(METRIC_NAMES):
        out[m_name] = boot["point"][col_idx]
        out[f"{m_name}_ci95"] = boot["ci95"][col_idx]
    return out


def _memoized_by_query(
    queries: Sequence[str],
    fn: Callable[[str], T],
) -> List[T]:
    cache: Dict[str, T] = {}
    out: List[T] = []
    for q in queries:
        if q not in cache:
            cache[q] = fn(q)
        out.append(cache[q])
    return out


def load_verified_external_models() -> Dict[str, Any]:
    """Verify baseline model SHA-256 manifest and load shared ATTACK-BERT & TRAM instances."""
    n_threads = max(4, os.cpu_count() or 4)
    torch.set_num_threads(n_threads)
    manifest = verify_manifest(MANIFEST_PATH)
    ab_model = SentenceTransformer(
        str(DEFAULT_ATTACK_BERT_DIR), device="cpu", local_files_only=True
    )
    tram = TramClassifier(max_length=512)

    # Verify ATTACK-BERT functional probe from MODELS.json
    ab_fc = manifest["functional_checks"]["attack_bert"]
    probe_ret = AttackBertRetriever(
        [ab_fc["sentence_a"]], ["probe"], device="cpu", windowed=False, model=ab_model
    )
    probe_cos = probe_ret.cosine(ab_fc["sentence_a"], ab_fc["sentence_b"])
    if abs(probe_cos - float(ab_fc["cosine"])) >= 1e-4:
        raise RuntimeError(
            f"ATTACK-BERT functional probe mismatch: got {probe_cos:.6f}, expected {ab_fc['cosine']}"
        )

    return {
        "manifest": manifest,
        "ab_model": ab_model,
        "ab_functional_cosine": float(probe_cos),
        "tram": tram,
        "torch_threads": n_threads,
    }


def _save_model_cache(cache_path: Optional[Path], payload: Dict[str, Any]) -> None:
    if cache_path is None:
        return
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = cache_path.with_suffix(".tmp")
    with tmp_path.open("wb") as fh:
        pickle.dump(payload, fh)
    tmp_path.replace(cache_path)


def rank_from_tram_subseq_probs(
    query: str,
    subseq_probs: Mapping[str, np.ndarray],
    *,
    window_n: int = 13,
    window_stride: int = 5,
    classes: Sequence[str] = TRAM_CLASSES,
) -> List[str]:
    """Reconstruct exact TRAM windowed ranking via max over 13-word subsequence scores."""
    subs = create_subsequences(query, n=window_n, stride=window_stride)
    max_probs = np.max([subseq_probs[s] for s in subs], axis=0)
    pairs = list(zip(classes, [float(p) for p in max_probs]))
    pairs.sort(key=lambda item: (-item[1], item[0]))
    return [tech for tech, _ in pairs]


def precompute_external_model_caches(
    indices: Mapping[str, KBIndex],
    unique_queries: Sequence[str],
    ext_models: Mapping[str, Any],
    *,
    cache_path: Optional[Path] = None,
) -> Tuple[Dict[Tuple[bool, str], np.ndarray], Dict[str, List[str]]]:
    """Precompute and checkpoint unique ATTACK-BERT doc/query embeddings and TRAM subsequence logits."""
    payload: Dict[str, Any] = {
        "ab_doc_cache": {},
        "ab_query_vecs": {},
        "tram_subseq_probs": {},
    }
    if cache_path is not None and cache_path.exists():
        with cache_path.open("rb") as fh:
            loaded = pickle.load(fh)
        payload["ab_doc_cache"] = dict(loaded.get("ab_doc_cache", {}))
        payload["ab_query_vecs"] = dict(loaded.get("ab_query_vecs", {}))
        payload["tram_subseq_probs"] = dict(loaded.get("tram_subseq_probs", {}))
        # Hydrate in-memory AttackBertRetriever module cache
        AB_EMBED_CACHE.update(payload["ab_doc_cache"])
        print(
            f"[P3] Loaded model cache: ab_docs={len(payload['ab_doc_cache'])}, "
            f"ab_queries={len(payload['ab_query_vecs'])}, tram_subs={len(payload['tram_subseq_probs'])}",
            flush=True,
        )

    ab_model = ext_models["ab_model"]
    tram: TramClassifier = ext_models["tram"]
    model_key = str(DEFAULT_ATTACK_BERT_DIR.resolve())

    # 1. Warm ATTACK-BERT document embeddings across all unique texts
    unique_doc_texts = sorted({r.text for ix in indices.values() for r in ix.recs})
    for windowed in (False, True):
        missing_docs = [
            t for t in unique_doc_texts if (model_key, windowed, t) not in AB_EMBED_CACHE
        ]
        if missing_docs:
            t_start = time.perf_counter()
            for start in range(0, len(missing_docs), 100):
                chunk = missing_docs[start : start + 100]
                AttackBertRetriever(
                    chunk,
                    [f"doc_{start + i}" for i in range(len(chunk))],
                    device="cpu",
                    windowed=windowed,
                    model=ab_model,
                )
                for t in chunk:
                    payload["ab_doc_cache"][(model_key, windowed, t)] = AB_EMBED_CACHE[
                        (model_key, windowed, t)
                    ]
                _save_model_cache(cache_path, payload)
                done = min(start + len(chunk), len(missing_docs))
                print(
                    f"[P3] ATTACK-BERT corpus (windowed={windowed}): {done}/{len(missing_docs)} "
                    f"({time.perf_counter() - t_start:.1f}s)",
                    flush=True,
                )

    # 2. Compute ATTACK-BERT query vectors per unique (windowed, query)
    probe_plain = AttackBertRetriever([], [], device="cpu", windowed=False, model=ab_model)
    probe_win = AttackBertRetriever([], [], device="cpu", windowed=True, model=ab_model)
    missing_q_plain = [q for q in unique_queries if (False, q) not in payload["ab_query_vecs"]]
    if missing_q_plain:
        t_start = time.perf_counter()
        for start in range(0, len(missing_q_plain), 128):
            chunk = missing_q_plain[start : start + 128]
            vecs = probe_plain._encode_plain(chunk)
            for q, vec in zip(chunk, vecs):
                payload["ab_query_vecs"][(False, q)] = vec
            _save_model_cache(cache_path, payload)
        print(
            f"[P3] ATTACK-BERT queries (windowed=False): {len(missing_q_plain)} encoded "
            f"({time.perf_counter() - t_start:.1f}s)",
            flush=True,
        )

    missing_q_win = [q for q in unique_queries if (True, q) not in payload["ab_query_vecs"]]
    if missing_q_win:
        t_start = time.perf_counter()
        for start in range(0, len(missing_q_win), 100):
            chunk = missing_q_win[start : start + 100]
            for q in chunk:
                payload["ab_query_vecs"][(True, q)] = probe_win.encode_query(q)
            _save_model_cache(cache_path, payload)
            done = min(start + len(chunk), len(missing_q_win))
            print(
                f"[P3] ATTACK-BERT queries (windowed=True): {done}/{len(missing_q_win)} "
                f"({time.perf_counter() - t_start:.1f}s)",
                flush=True,
            )

    # 3. Compute TRAM scores for all unique 13-word subsequences (batch=32, max_length=512)
    unique_subs = sorted(
        {
            sub
            for q in unique_queries
            for sub in create_subsequences(q, n=tram.window_n, stride=tram.window_stride)
        }
    )
    missing_subs = [s for s in unique_subs if s not in payload["tram_subseq_probs"]]
    if missing_subs:
        t_start = time.perf_counter()
        pad_id = int(tram.tokenizer.pad_token_id)
        batch_sz = 32
        checkpoint_every = 128
        with torch.no_grad():
            since_ckpt = 0
            for start in range(0, len(missing_subs), batch_sz):
                chunk = missing_subs[start : start + batch_sz]
                tok = tram.tokenizer(
                    chunk,
                    return_tensors="pt",
                    padding="max_length",
                    truncation=True,
                    max_length=tram.max_length,
                ).input_ids.to(tram.device)
                mask = tok.ne(pad_id).to(dtype=torch.long)
                probs = tram.model(tok, attention_mask=mask).logits.sigmoid().cpu().numpy().astype(np.float32)
                for sub, prob_vec in zip(chunk, probs):
                    payload["tram_subseq_probs"][sub] = prob_vec
                since_ckpt += len(chunk)
                if since_ckpt >= checkpoint_every or (start + len(chunk)) >= len(missing_subs):
                    _save_model_cache(cache_path, payload)
                    since_ckpt = 0
                    done = min(start + len(chunk), len(missing_subs))
                    elapsed = time.perf_counter() - t_start
                    rate = done / max(elapsed, 1e-6)
                    eta = (len(missing_subs) - done) / max(rate, 1e-6)
                    print(
                        f"[P3] TRAM unique subseqs: {done}/{len(missing_subs)} "
                        f"({elapsed:.1f}s, ETA {eta:.0f}s)",
                        flush=True,
                    )

    tram_ranked_cache: Dict[str, List[str]] = {
        q: rank_from_tram_subseq_probs(
            q,
            payload["tram_subseq_probs"],
            window_n=tram.window_n,
            window_stride=tram.window_stride,
        )
        for q in unique_queries
    }
    return payload["ab_query_vecs"], tram_ranked_cache


def _rank_attack_bert_with_cache(
    retriever: AttackBertRetriever,
    query: str,
    ab_query_vecs: Optional[Mapping[Tuple[bool, str], np.ndarray]],
) -> List[str]:
    if ab_query_vecs is not None and (retriever.windowed, query) in ab_query_vecs:
        qvec = ab_query_vecs[(retriever.windowed, query)]
        sims = retriever.embeddings @ qvec
        order = np.argsort(-sims, kind="stable")
        return [retriever.ids[int(i)] for i in order]
    return retriever.rank(query)


def _score_setting(
    rows: Sequence[Mapping[str, Any]],
    *,
    track: str,
    form: str,
    kb_label: str,
    row_set: str,
    ix: KBIndex,
    dahr_cfg: DAHRConfig,
    ab_plain: Optional[AttackBertRetriever],
    ab_win: Optional[AttackBertRetriever],
    ab_query_vecs: Optional[Mapping[Tuple[bool, str], np.ndarray]],
    tram_ranked_cache: Dict[str, List[str]],
    tram: Optional[TramClassifier],
    filter_name: str = "all_rows",
) -> Dict[str, Any]:
    """Score all methods on a specific `(row_set, track, kb_label, form, filter_name)` slice."""
    n = len(rows)
    if n == 0:
        raise ValueError(f"Empty row set for {(track, form, kb_label, row_set, filter_name)}")

    if track == "B":
        queries = [str(r["track_b_query"]) for r in rows]
        alerts = [r["track_b_alert"] for r in rows]
    else:
        queries = [str(r["queries"][form]) for r in rows]
        alerts = [r["alert"] for r in rows]
    truths = [str(r["truth"]) for r in rows]

    # 1. DAHR
    dahr_orders = [rank_dahr(ix, q, a, dahr_cfg).ids for q, a in zip(queries, alerts)]
    dahr_ranks = [rank_of_exact_truth(order, truth) for order, truth in zip(dahr_orders, truths)]

    # 2. BM25 (depends on query string and ix only)
    bm25_orders = _memoized_by_query(queries, lambda q: rank_bm25(ix, q).ids)
    bm25_ranks = [rank_of_exact_truth(order, truth) for order, truth in zip(bm25_orders, truths)]

    method_ranks_all: Dict[str, List[int]] = {
        "dahr": dahr_ranks,
        "bm25": bm25_ranks,
    }

    # 3. ATTACK-BERT (plain & windowed)
    if ab_plain is not None:
        ab_plain_orders = _memoized_by_query(
            queries, lambda q: _rank_attack_bert_with_cache(ab_plain, q, ab_query_vecs)
        )
        method_ranks_all["attack_bert"] = [
            rank_of_exact_truth(order, truth) for order, truth in zip(ab_plain_orders, truths)
        ]
    if ab_win is not None:
        ab_win_orders = _memoized_by_query(
            queries, lambda q: _rank_attack_bert_with_cache(ab_win, q, ab_query_vecs)
        )
        method_ranks_all["attack_bert_windowed"] = [
            rank_of_exact_truth(order, truth) for order, truth in zip(ab_win_orders, truths)
        ]

    # 4. TRAM windowed (exact/parent x all/covered)
    exact_set = set(TRAM_CLASSES)
    parent_set = {parent_technique(c) for c in TRAM_CLASSES}
    exact_cov_idx = [i for i, t in enumerate(truths) if t in exact_set]
    parent_cov_idx = [i for i, t in enumerate(truths) if parent_technique(t) in parent_set]

    tram_view_indices: Dict[str, List[int]] = {}
    tram_view_ranks: Dict[str, List[int]] = {}
    if tram is not None:
        for q in queries:
            if q not in tram_ranked_cache:
                tram_ranked_cache[q] = [tech for tech, _ in tram.rank(q, windowed=True)]
        tram_orders = [tram_ranked_cache[q] for q in queries]

        all_idx = list(range(n))
        for level, cov_idx in (("exact", exact_cov_idx), ("parent", parent_cov_idx)):
            for scope, idx_list in (("all", all_idx), ("covered", cov_idx)):
                m_key = f"tram_{level}_{scope}"
                tram_view_indices[m_key] = idx_list
                tram_view_ranks[m_key] = [
                    match_rank(tram_orders[i], truths[i], level=level) for i in idx_list
                ]

    # Build per-env and pooled metric rows
    summary_rows: List[Dict[str, Any]] = []
    # Map method -> {env_or_pooled: (eval_indices, ranks)}
    hits_by_method_scope: Dict[str, Dict[str, Tuple[List[int], List[int]]]] = defaultdict(dict)

    scopes: List[Tuple[str, List[int]]] = [
        (env, [i for i, r in enumerate(rows) if r["env"] == env]) for env in ENVS
    ]
    scopes.append(("POOLED", list(range(n))))

    all_methods_ordered = list(method_ranks_all.keys()) + list(tram_view_ranks.keys())

    for m_name in all_methods_ordered:
        is_tram_subset = m_name in tram_view_indices
        if is_tram_subset:
            valid_idx_map = {orig_i: pos for pos, orig_i in enumerate(tram_view_indices[m_name])}
            m_ranks_source = tram_view_ranks[m_name]
            match_level = "parent" if "_parent_" in m_name else "exact"
            cov_scope = "covered" if m_name.endswith("_covered") else "all"
        else:
            valid_idx_map = {i: i for i in range(n)}
            m_ranks_source = method_ranks_all[m_name]
            match_level = "exact"
            cov_scope = "all"

        for scope_env, env_indices in scopes:
            eval_indices = [i for i in env_indices if i in valid_idx_map]
            if not eval_indices:
                continue
            eval_rows = [rows[i] for i in eval_indices]
            eval_ranks = [m_ranks_source[valid_idx_map[i]] for i in eval_indices]
            hits_by_method_scope[m_name][scope_env] = (
                eval_indices,
                [1 if rk == 1 else 0 for rk in eval_ranks],
            )
            stats_dict = summarize_ranks_with_bootstrap(eval_ranks, eval_rows, scope_env)
            summary_rows.append(
                {
                    "row_set": row_set,
                    "filter": filter_name,
                    "track": track,
                    "kb": kb_label,
                    "form": form,
                    "method": m_name,
                    "match_level": match_level,
                    "coverage_scope": cov_scope,
                    "env": scope_env,
                    **stats_dict,
                }
            )

    # Paired exact McNemar: dahr vs every other method on matching indices
    paired_rows: List[Dict[str, Any]] = []
    dahr_full_hits = [1 if rk == 1 else 0 for rk in dahr_ranks]
    for m_name in all_methods_ordered:
        if m_name == "dahr":
            continue
        for scope_env, _env_indices in scopes:
            if scope_env not in hits_by_method_scope[m_name]:
                continue
            eval_indices, other_hits = hits_by_method_scope[m_name][scope_env]
            dahr_matched_hits = [dahr_full_hits[i] for i in eval_indices]
            mc = exact_mcnemar(dahr_matched_hits, other_hits)
            paired_rows.append(
                {
                    "row_set": row_set,
                    "filter": filter_name,
                    "track": track,
                    "kb": kb_label,
                    "form": form,
                    "env": scope_env,
                    "method_a": "dahr",
                    "method_b": m_name,
                    "match_level_b": "parent" if m_name.startswith("tram_parent") else "exact",
                    "coverage_scope_b": "covered" if m_name.endswith("_covered") else "all",
                    **mc,
                }
            )

    # Per-scenario P@1 breakdown
    per_scenario_rows: List[Dict[str, Any]] = []
    for sid in ALL_SCENARIOS:
        scen_indices = [i for i, r in enumerate(rows) if r["scenario"] == sid]
        truths_in_scen = sorted({truths[i] for i in scen_indices})
        for m_name in all_methods_ordered:
            is_tram_subset = m_name in tram_view_indices
            if is_tram_subset:
                valid_idx_map = {orig_i: pos for pos, orig_i in enumerate(tram_view_indices[m_name])}
                m_ranks_source = tram_view_ranks[m_name]
            else:
                valid_idx_map = {i: i for i in range(n)}
                m_ranks_source = method_ranks_all[m_name]

            rec: Dict[str, Any] = {
                "row_set": row_set,
                "filter": filter_name,
                "track": track,
                "kb": kb_label,
                "form": form,
                "scenario": sid,
                "truths": ",".join(truths_in_scen),
                "method": m_name,
            }
            for scope_env in (*ENVS, "POOLED"):
                if scope_env == "POOLED":
                    cand_idx = scen_indices
                else:
                    cand_idx = [i for i in scen_indices if rows[i]["env"] == scope_env]
                matched = [i for i in cand_idx if i in valid_idx_map]
                key_prefix = scope_env.lower() if scope_env != "POOLED" else "pooled"
                rec[f"{key_prefix}_n"] = len(matched)
                if matched:
                    rec[f"{key_prefix}_p1"] = float(
                        np.mean([1.0 if m_ranks_source[valid_idx_map[i]] == 1 else 0.0 for i in matched])
                    )
                else:
                    rec[f"{key_prefix}_p1"] = None
            per_scenario_rows.append(rec)

    return {
        "summary_rows": summary_rows,
        "paired_rows": paired_rows,
        "per_scenario_rows": per_scenario_rows,
        "dahr_ranks": dahr_ranks,
        "bm25_ranks": bm25_ranks,
    }


def compute_secondary_cross_env(
    primary_rows: Sequence[Mapping[str, Any]],
    secondary_kb_map: Mapping[Tuple[str, str], Mapping[str, Any]],
    dahr_cfg: DAHRConfig,
    *,
    form: str = PRIMARY_TRACK_A_FORM,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Compute the 3x3 cross-environment evaluation (DAHR & BM25) over regenerated (env, subnet) KBs."""
    # Build the 9 KBIndex instances (K_ALL non-empty rules for each (X, subnet))
    indices_by_xs: Dict[Tuple[str, str], KBIndex] = {}
    subnets_by_x: Dict[str, List[str]] = defaultdict(list)
    for (x_env, subnet), entry in sorted(secondary_kb_map.items()):
        indices_by_xs[(x_env, subnet)] = make_index_from_knowledge(
            entry["dks_k_all_non_empty"],
            corpus=CORPUS_NAME,
            with_field=True,
            lexicon=False,
        )
        subnets_by_x[x_env].append(subnet)

    rows_by_y: Dict[str, List[Mapping[str, Any]]] = {
        y_env: [r for r in primary_rows if r["env"] == y_env] for y_env in ENVS
    }

    per_subnet_cells: List[Dict[str, Any]] = []
    matrix_cells: List[Dict[str, Any]] = []
    diagonal_capture_matched: List[Dict[str, Any]] = []

    for method in ("dahr", "bm25"):
        for x_env in ENVS:
            for y_env in ENVS:
                y_rows = rows_by_y[y_env]
                subnet_metric_vals: Dict[str, List[float]] = {m: [] for m in METRIC_NAMES}
                subnet_details: List[Dict[str, Any]] = []

                for subnet in subnets_by_x[x_env]:
                    ix_xs = indices_by_xs[(x_env, subnet)]
                    if method == "dahr":
                        orders = [
                            rank_dahr(ix_xs, str(r["queries"][form]), r["alert"], dahr_cfg).ids
                            for r in y_rows
                        ]
                    else:
                        orders = _memoized_by_query(
                            [str(r["queries"][form]) for r in y_rows],
                            lambda q, ix=ix_xs: rank_bm25(ix, q).ids,
                        )
                    ranks = [
                        rank_of_exact_truth(order, str(r["truth"])) for order, r in zip(orders, y_rows)
                    ]
                    mat = metric_matrix_from_ranks(ranks)
                    means = mat.mean(axis=0)
                    sub_rec = {
                        "method": method,
                        "form": form,
                        "kb_env_X": x_env,
                        "kb_subnet_X": subnet,
                        "alert_env_Y": y_env,
                        "n": len(y_rows),
                        **{m: float(means[i]) for i, m in enumerate(METRIC_NAMES)},
                    }
                    per_subnet_cells.append(sub_rec)
                    subnet_details.append(sub_rec)
                    for i, m in enumerate(METRIC_NAMES):
                        subnet_metric_vals[m].append(float(means[i]))

                cell_rec: Dict[str, Any] = {
                    "method": method,
                    "form": form,
                    "kb_env_X": x_env,
                    "alert_env_Y": y_env,
                    "n_alerts": len(y_rows),
                    "n_subnets_X": len(subnets_by_x[x_env]),
                    "subnets_X": list(subnets_by_x[x_env]),
                }
                for m in METRIC_NAMES:
                    vals = subnet_metric_vals[m]
                    cell_rec[f"{m}_mean"] = float(np.mean(vals))
                    cell_rec[f"{m}_min"] = float(np.min(vals))
                    cell_rec[f"{m}_max"] = float(np.max(vals))
                matrix_cells.append(cell_rec)

        # Diagonal: each capture's OWN deployed (Y, capture.subnet) rule set
        all_matched_ranks: List[int] = []
        all_matched_rows: List[Mapping[str, Any]] = []
        for y_env in ENVS:
            y_rows = rows_by_y[y_env]
            y_ranks: List[int] = []
            for r in y_rows:
                ix_own = indices_by_xs[(y_env, str(r["subnet"]))]
                q = str(r["queries"][form])
                if method == "dahr":
                    order = rank_dahr(ix_own, q, r["alert"], dahr_cfg).ids
                else:
                    order = rank_bm25(ix_own, q).ids
                y_ranks.append(rank_of_exact_truth(order, str(r["truth"])))
            diag_stats = summarize_ranks_with_bootstrap(
                y_ranks, y_rows, y_env, seed=seed, draws=draws
            )
            diagonal_capture_matched.append(
                {
                    "method": method,
                    "form": form,
                    "env": y_env,
                    "rule_source": "capture_own_deployed_rule_set",
                    **diag_stats,
                }
            )
            all_matched_ranks.extend(y_ranks)
            all_matched_rows.extend(y_rows)

        pooled_diag_stats = summarize_ranks_with_bootstrap(
            all_matched_ranks, all_matched_rows, "POOLED", seed=seed, draws=draws
        )
        diagonal_capture_matched.append(
            {
                "method": method,
                "form": form,
                "env": "POOLED",
                "rule_source": "capture_own_deployed_rule_set",
                **pooled_diag_stats,
            }
        )

    return {
        "matrix_3x3": matrix_cells,
        "per_subnet_cells": per_subnet_cells,
        "diagonal_capture_matched": diagonal_capture_matched,
    }


def run_p3_evaluation(
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Dict[str, Any]] = None,
    *,
    repo_root: Path = REPO_ROOT,
    run_secondary_3x3: bool = True,
    secondary_kb_map: Optional[Mapping[Tuple[str, str], Mapping[str, Any]]] = None,
    model_cache_path: Optional[Path] = None,
    external_models: Optional[Dict[str, Any]] = None,
    skip_external_models: bool = False,
) -> Dict[str, Any]:
    """Run the full P3 benchmark, paired tests, per-scenario breakdown, and 3x3 cross-env matrix."""
    t0 = time.perf_counter()
    if dataset is None:
        dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    if p3_data is None:
        p3_data = build_p3_rows(dataset, inject_stock_templates=True)

    configs = load_frozen_dahr_configs(repo_root)
    cfg_a = configs["track_a"]
    cfg_b = configs["track_b"]

    ks = build_knowledge_sets(repo_root)
    k_all_dks: List[DetectorKnowledge] = [d for d in ks["dks_k_all"] if d.technique]
    k_des_dks: List[DetectorKnowledge] = [d for d in ks["dks_k_designated"] if d.technique]

    # Verify the pre-registered K_ALL (without empty-technique stock rules) hash prefix 38d1d3de...
    k_all_hash = ks["summary_k_all"]["sha256_non_empty_techniques"]
    if not k_all_hash.startswith("38d1d3de"):
        raise RuntimeError(f"Unexpected K_ALL non-empty hash: {k_all_hash}")

    sec_kb_map = secondary_kb_map
    if run_secondary_3x3 and sec_kb_map is None:
        print("[P3] Rebuilding and verifying 3x3 secondary (env, subnet) knowledge sets...", flush=True)
        sec_kb_map = build_secondary_knowledge_sets(dataset=dataset, repo_root=repo_root)

    minilm_status = check_minilm_onnx_available(repo_root)
    if skip_external_models:
        ext_models = None
    elif external_models is not None:
        ext_models = external_models
    else:
        print("[P3] Verifying and loading ATTACK-BERT + TRAM models...", flush=True)
        ext_models = load_verified_external_models()

    ab_model = ext_models["ab_model"] if ext_models else None
    tram = ext_models["tram"] if ext_models else None

    ix_k_all = make_index_from_knowledge(k_all_dks, corpus=CORPUS_NAME, with_field=True, lexicon=False)
    ix_k_des = make_index_from_knowledge(k_des_dks, corpus=CORPUS_NAME, with_field=True, lexicon=False)
    ix_track_b = make_track_b_index(CORPUS_NAME)

    row_sets: Dict[str, List[Mapping[str, Any]]] = {
        "PRIMARY": p3_data["primary"],
        "SECONDARY": p3_data["secondary"],
    }

    ab_query_vecs: Optional[Dict[Tuple[bool, str], np.ndarray]] = None
    tram_ranked_cache: Dict[str, List[str]] = {}
    ab_retrievers: Dict[Tuple[str, bool], Optional[AttackBertRetriever]] = {}

    if ext_models is not None and ab_model is not None:
        all_unique_queries = sorted(
            {
                str(r["queries"]["raw"])
                for r in p3_data["secondary"]
            }
            | {str(r["queries"]["title_raw"]) for r in p3_data["secondary"]}
            | {
                str(r["queries"]["rewrite"])
                for r in p3_data["secondary"]
                if r["scenario"] in S1_TO_S10_SET
            }
            | {str(r["track_b_query"]) for r in p3_data["secondary"]}
        )
        ab_query_vecs, tram_ranked_cache = precompute_external_model_caches(
            {"K_ALL": ix_k_all, "K_DESIGNATED": ix_k_des, "mitre": ix_track_b},
            all_unique_queries,
            ext_models,
            cache_path=model_cache_path,
        )
        for kb_label, ix in (("K_ALL", ix_k_all), ("K_DESIGNATED", ix_k_des), ("mitre", ix_track_b)):
            texts = [r.text for r in ix.recs]
            ids = list(ix.ids)
            ab_retrievers[(kb_label, False)] = AttackBertRetriever(
                texts, ids, device="cpu", windowed=False, model=ab_model
            )
            ab_retrievers[(kb_label, True)] = AttackBertRetriever(
                texts, ids, device="cpu", windowed=True, model=ab_model
            )
    else:
        for kb_label in ("K_ALL", "K_DESIGNATED", "mitre"):
            ab_retrievers[(kb_label, False)] = None
            ab_retrievers[(kb_label, True)] = None

    all_summary_rows: List[Dict[str, Any]] = []
    all_paired_rows: List[Dict[str, Any]] = []
    per_scenario_tables: List[Dict[str, Any]] = []

    print("[P3] Scoring Track B and Track A settings...", flush=True)
    # Track B across PRIMARY and SECONDARY
    for row_set_name, rows in row_sets.items():
        scored_b = _score_setting(
            rows,
            track="B",
            form="indep",
            kb_label="mitre",
            row_set=row_set_name,
            ix=ix_track_b,
            dahr_cfg=cfg_b,
            ab_plain=ab_retrievers[("mitre", False)],
            ab_win=ab_retrievers[("mitre", True)],
            ab_query_vecs=ab_query_vecs,
            tram_ranked_cache=tram_ranked_cache,
            tram=tram,
        )
        all_summary_rows.extend(scored_b["summary_rows"])
        all_paired_rows.extend(scored_b["paired_rows"])
        if row_set_name == "PRIMARY":
            per_scenario_tables.extend(scored_b["per_scenario_rows"])

    # Track A across K_ALL and K_DESIGNATED, PRIMARY and SECONDARY
    for kb_label, ix_a in (("K_ALL", ix_k_all), ("K_DESIGNATED", ix_k_des)):
        for row_set_name, rows in row_sets.items():
            for form in TRACK_A_FORMS:
                if form == "rewrite":
                    eval_rows = [r for r in rows if r["scenario"] in S1_TO_S10_SET]
                    filter_tag = "s1_s10_only"
                else:
                    eval_rows = list(rows)
                    filter_tag = "all_rows"
                scored_a = _score_setting(
                    eval_rows,
                    track="A",
                    form=form,
                    kb_label=kb_label,
                    row_set=row_set_name,
                    ix=ix_a,
                    dahr_cfg=cfg_a,
                    ab_plain=ab_retrievers[(kb_label, False)],
                    ab_win=ab_retrievers[(kb_label, True)],
                    ab_query_vecs=ab_query_vecs,
                    tram_ranked_cache=tram_ranked_cache,
                    tram=tram,
                    filter_name=filter_tag,
                )
                all_summary_rows.extend(scored_a["summary_rows"])
                all_paired_rows.extend(scored_a["paired_rows"])
                if kb_label == "K_ALL" and row_set_name == "PRIMARY" and form == PRIMARY_TRACK_A_FORM:
                    per_scenario_tables.extend(scored_a["per_scenario_rows"])

    # Sensitivity without the 250 <NA>[N] rows (Track A K_ALL, raw & title_raw, PRIMARY & SECONDARY)
    na_sensitivity_counts: Dict[str, int] = {}
    for row_set_name, rows in row_sets.items():
        filtered_rows = [r for r in rows if BRACKET_NA_FLAG not in r["query_flags"]]
        na_sensitivity_counts[f"{row_set_name}_total"] = len(rows)
        na_sensitivity_counts[f"{row_set_name}_with_na_bracket"] = len(rows) - len(filtered_rows)
        na_sensitivity_counts[f"{row_set_name}_without_na_bracket"] = len(filtered_rows)
        for form in ("raw", "title_raw"):
            scored_no_na = _score_setting(
                filtered_rows,
                track="A",
                form=form,
                kb_label="K_ALL",
                row_set=row_set_name,
                ix=ix_k_all,
                dahr_cfg=cfg_a,
                ab_plain=ab_retrievers[("K_ALL", False)],
                ab_win=ab_retrievers[("K_ALL", True)],
                ab_query_vecs=ab_query_vecs,
                tram_ranked_cache=tram_ranked_cache,
                tram=tram,
                filter_name="without_bracket_na",
            )
            all_summary_rows.extend(scored_no_na["summary_rows"])
            all_paired_rows.extend(scored_no_na["paired_rows"])

    # Apply Holm-Bonferroni correction within P3:
    # 1) main P3 paired family: PRIMARY, K_ALL raw + Track B mitre indep (56 hypotheses across E1/E2/E3/POOLED)
    # 2) all P3 PRIMARY paired comparisons (all_rows + s1_s10_only)
    main_idx = [
        i
        for i, pr in enumerate(all_paired_rows)
        if pr["row_set"] == "PRIMARY"
        and pr["filter"] == "all_rows"
        and ((pr["track"] == "A" and pr["kb"] == "K_ALL" and pr["form"] == PRIMARY_TRACK_A_FORM) or pr["track"] == "B")
    ]
    if main_idx:
        main_holm = holm_bonferroni([all_paired_rows[i]["p_mcnemar_exact"] for i in main_idx])
        for i, padj in zip(main_idx, main_holm):
            all_paired_rows[i]["p_holm_p3_main"] = padj
            all_paired_rows[i]["in_p3_main_family"] = True
    for i, pr in enumerate(all_paired_rows):
        pr.setdefault("p_holm_p3_main", None)
        pr.setdefault("in_p3_main_family", False)

    all_holm = holm_bonferroni([pr["p_mcnemar_exact"] for pr in all_paired_rows])
    for pr, padj in zip(all_paired_rows, all_holm):
        pr["p_holm_p3_all"] = padj

    # Misfire finding on alert_normalizer (S11-S29 in PRIMARY & SECONDARY)
    misfire_primary = sum(1 for r in p3_data["primary"] if NORMALIZER_MISMATCH_FLAG in r["query_flags"])
    misfire_secondary = sum(
        1 for r in p3_data["secondary"] if NORMALIZER_MISMATCH_FLAG in r["query_flags"]
    )
    non_s1_s10_primary = sum(1 for r in p3_data["primary"] if r["scenario"] not in S1_TO_S10_SET)
    non_s1_s10_secondary = sum(1 for r in p3_data["secondary"] if r["scenario"] not in S1_TO_S10_SET)

    # TRAM coverage over active PRIMARY 23 techniques and 25 study techniques
    active_primary_techs = sorted({str(r["truth"]) for r in p3_data["primary"]})
    tram_cov_active23 = technique_coverage(active_primary_techs, TRAM_CLASSES)

    # Secondary cross-environment 3x3 analysis (DAHR & BM25 only)
    cross_env = None
    if sec_kb_map is not None:
        print("[P3] Computing 3x3 cross-environment evaluation...", flush=True)
        cross_env = compute_secondary_cross_env(
            p3_data["primary"],
            sec_kb_map,
            cfg_a,
            form=PRIMARY_TRACK_A_FORM,
        )

    elapsed_s = time.perf_counter() - t0
    return {
        "metadata": {
            "primary_track_a_form": PRIMARY_TRACK_A_FORM,
            "primary_track_a_form_justification": (
                "Matches manuscript Table 1 in sentinelmesh_x/experiments/m7_build_tables_figures.py:23 "
                "(form == 'raw', kb == 'auto', corpus == 'corpus_full')."
            ),
            "track_a_dahr_config": cfg_a.__dict__,
            "track_b_dahr_config": cfg_b.__dict__,
            "k_all_total_rules": ks["summary_k_all"]["num_rules"],
            "k_all_rules_used_for_dahr": len(k_all_dks),
            "k_all_excluded_empty_technique_rules": ks["summary_k_all"]["num_rules_without_technique"],
            "k_all_hash_used": k_all_hash,
            "k_designated_rules_used": len(k_des_dks),
            "k_designated_hash": ks["summary_k_designated"]["sha256_tools_knowledge_hash"],
            "bootstrap_draws": BOOT_DRAWS_DEFAULT,
            "bootstrap_seed": BOOT_SEED_DEFAULT,
            "bootstrap_per_env": "two_way_capture_x_scenario",
            "bootstrap_pooled": "two_way_env_x_scenario",
            "minilm_status": minilm_status,
            "external_models": (
                {
                    "attack_bert_functional_cosine": ext_models["ab_functional_cosine"],
                    "attack_bert_rev": ext_models["manifest"]["models"]["attack-bert"]["revision"],
                    "tram_rev": ext_models["manifest"]["models"]["tram-multi-label"]["revision"],
                    "tram_num_classes": len(TRAM_CLASSES),
                }
                if ext_models
                else {"skipped": True}
            ),
            "tram_coverage_active_23": tram_cov_active23,
            "normalizer_misfire_finding": {
                "primary_s11_s29_total": non_s1_s10_primary,
                "primary_s11_s29_misfired": misfire_primary,
                "secondary_s11_s29_total": non_s1_s10_secondary,
                "secondary_s11_s29_misfired": misfire_secondary,
                "examples": p3_data["query_audit"]["normalizer_cross_scenario_rewrite_examples"],
            },
            "bracket_na_counts": na_sensitivity_counts,
            "paired_main_family_size": len(main_idx),
            "paired_all_family_size": len(all_paired_rows),
            "elapsed_seconds": round(elapsed_s, 3),
        },
        "summary_rows": all_summary_rows,
        "paired_rows": all_paired_rows,
        "per_scenario_rows": per_scenario_tables,
        "cross_env_3x3": cross_env,
    }
