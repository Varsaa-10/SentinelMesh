"""A9b (exploratory post-P1-P6): Computational cost benchmark on a single CPU thread.

Following sentinelmesh_x/experiments/m6_efficiency.py and m8_dense_cost.py:
  1. Single CPU thread enforced (OMP/MKL/OPENBLAS/NUMEXPR=1, torch.set_num_threads(1),
     threadpoolctl limits=1) with CPU model, cores, RAM, and no-GPU status recorded.
  2. Per-method cost at 706 records (K_ALL) over the 834 PRIMARY alerts (Track A raw) for:
     - dahr
     - bm25
     - tfidf
     - attack_bert
     - attack_bert_windowed
     - tram_windowed
     Each method runs in an isolated single-thread subprocess so tracemalloc and process RSS
     reflect that method alone without cross-contamination. Reports model load / index build
     time, median and 95th-percentile query latency, throughput, and peak memory.
  3. Full SafePipeline throughput (both full & trusted retrieval views, calibration, policy gate,
     simulated SafeExecutor, hash-chained AuditLog append) on 1,000, 10,000, and all 44,018
     benign-only alerts.
  4. Knowledge-base scaling with synthetic replicas of the 706 records up to 24,710 records
     (scales 1, 2, 7, 14, 35 -> 706, 1412, 4942, 9884, 24710), matching m6_efficiency.py.

Outputs:
  - results_env2/A9b_efficiency.json
  - results_env2/A9b_efficiency.csv
"""

from __future__ import annotations

import os

# Enforce single-threaded BLAS/OpenMP/tokenizers before importing numpy/scipy/torch/sklearn.
for _env_var in (
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "BLIS_NUM_THREADS",
):
    os.environ[_env_var] = "1"
os.environ["TOKENIZERS_PARALLELISM"] = "false"

import argparse  # noqa: E402
import contextlib  # noqa: E402
import csv  # noqa: E402
import json  # noqa: E402
import pickle  # noqa: E402
import platform  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import tracemalloc  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple  # noqa: E402

import numpy as np  # noqa: E402
import psutil  # noqa: E402
from threadpoolctl import threadpool_limits  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from eval.alert_query import build_query  # noqa: E402
from sentinelmesh_x.audit import AuditLog, verify_chain  # noqa: E402
from sentinelmesh_x.retrieval import (  # noqa: E402
    BM25Index,
    DAHRConfig,
    KBIndex,
    TfidfIndex,
    _rank,
    make_records,
    rank_bm25,
    rank_dahr,
    rank_tfidf,
)

from analysis_env2.dataset import LoadedDataset, load_dataset  # noqa: E402
from analysis_env2.kb_builder import build_knowledge_sets, build_raw_from_knowledge  # noqa: E402
from analysis_env2.p3_rows import build_p3_rows, ensure_stock_templates_loaded  # noqa: E402
from analysis_env2.pipeline_a8c import (  # noqa: E402
    build_pipeline_resources,
    load_track_a_dahr_config,
    make_safe_pipeline,
)

RESULTS_DIR = REPO_ROOT / "results_env2"
KB_SCALES: Tuple[int, ...] = (1, 2, 7, 14, 35)
PIPELINE_BATCH_SIZES: Tuple[int, ...] = (1000, 10000, 44018)
METHOD_ORDER: Tuple[str, ...] = (
    "dahr",
    "bm25",
    "tfidf",
    "attack_bert",
    "attack_bert_windowed",
    "tram_windowed",
)


def _ensure_torch_single_thread() -> Optional[int]:
    """Import torch only when needed (or already loaded) and pin to 1 thread."""
    import torch

    torch.set_num_threads(1)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass
    return int(torch.get_num_threads())


@contextlib.contextmanager
def single_thread_context(*, with_torch: bool = False) -> Iterator[None]:
    """Ensure BLAS (and optionally PyTorch) threadpools stay pinned to 1 CPU thread."""
    if with_torch or "torch" in sys.modules:
        _ensure_torch_single_thread()
    with threadpool_limits(limits=1):
        yield


def _read_cpu_model() -> str:
    if sys.platform == "win32":
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            )
            name = str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
            winreg.CloseKey(key)
            if name:
                return name
        except OSError:
            pass
    else:
        try:
            cpuinfo = Path("/proc/cpuinfo")
            if cpuinfo.exists():
                for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                    if line.lower().startswith("model name") and ":" in line:
                        return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or "unknown"


def get_process_memory_mb() -> Dict[str, float]:
    """Return current RSS and process peak RSS (MiB) cross-platform."""
    proc = psutil.Process()
    mi = proc.memory_info()
    rss_mb = float(mi.rss) / (1024.0 * 1024.0)
    peak_bytes = getattr(mi, "peak_wset", None)
    if peak_bytes is not None and peak_bytes > 0:
        peak_rss_mb = float(peak_bytes) / (1024.0 * 1024.0)
    else:
        try:
            import resource  # type: ignore

            ru = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            peak_rss_mb = ru / (1024.0 * 1024.0) if sys.platform == "darwin" else ru / 1024.0
        except Exception:
            peak_rss_mb = rss_mb
    return {"rss_MB": rss_mb, "peak_rss_MB": peak_rss_mb}


def collect_hardware_info() -> Dict[str, Any]:
    """Collect CPU model, core counts, RAM, OS, Python, thread pinning, and no-GPU status."""
    import torch

    _ensure_torch_single_thread()
    mem_total_mb = int(psutil.virtual_memory().total // (1024 * 1024))
    cuda_avail = bool(torch.cuda.is_available())
    return {
        "cpu_model": _read_cpu_model(),
        "physical_cores": int(psutil.cpu_count(logical=False) or 1),
        "logical_cores": int(psutil.cpu_count(logical=True) or os.cpu_count() or 1),
        "ram_total_MB": mem_total_mb,
        "os": platform.platform(),
        "python": platform.python_version(),
        "gpu": "none used (CPU only)",
        "cuda_available": cuda_avail,
        "gpu_used": False,
        "threads_configured": 1,
        "torch_num_threads": int(torch.get_num_threads()),
        "env_threads": {
            "OMP_NUM_THREADS": os.environ.get("OMP_NUM_THREADS"),
            "MKL_NUM_THREADS": os.environ.get("MKL_NUM_THREADS"),
            "OPENBLAS_NUM_THREADS": os.environ.get("OPENBLAS_NUM_THREADS"),
            "TOKENIZERS_PARALLELISM": os.environ.get("TOKENIZERS_PARALLELISM"),
        },
    }


def build_scaled_raw(
    base_raw: Sequence[Mapping[str, Any]],
    scale: int,
) -> List[Dict[str, Any]]:
    """Replicate KB records synthetically `scale` times (matching m6_efficiency.py)."""
    if scale < 1:
        raise ValueError(f"scale must be >= 1, got {scale}")
    out = [dict(r) for r in base_raw]
    for k in range(1, scale):
        for r in base_raw:
            r2 = dict(r)
            r2["id"] = f"{r['id']}#{k}"
            r2["description"] = f"{r.get('description', '')} variant{k}".strip()
            out.append(r2)
    return out


def latency_summary_ms(latencies_ms: Sequence[float], wall_s: float) -> Dict[str, Any]:
    """Summarize latency percentiles (median, p95, p99, mean) and QPS."""
    arr = np.asarray(latencies_ms, dtype=np.float64)
    if len(arr) == 0:
        raise ValueError("latencies_ms cannot be empty")
    return {
        "n_queries": int(len(arr)),
        "p50_ms": float(np.percentile(arr, 50)),
        "p95_ms": float(np.percentile(arr, 95)),
        "p99_ms": float(np.percentile(arr, 99)),
        "mean_ms": float(arr.mean()),
        "wall_s": float(wall_s),
        "throughput_qps": float(len(arr) / wall_s) if wall_s > 0 else 0.0,
    }


def measure_method_in_process(
    method: str,
    *,
    raw_k_all: Sequence[Mapping[str, Any]],
    field_dks: Sequence[Any],
    queries: Sequence[str],
    alerts: Sequence[Mapping[str, Any]],
    cfg_a: DAHRConfig,
    warmup_count: int = 5,
    dedup_tram_unique_queries: bool = True,
) -> Dict[str, Any]:
    """Measure build time, per-query latency, tracemalloc, and process RSS for one method."""
    if len(queries) != len(alerts):
        raise ValueError("queries and alerts must have equal length")
    ensure_stock_templates_loaded()
    recs = make_records([dict(r) for r in raw_k_all], use_mitre_sigs=True)
    texts = [r.text for r in recs]
    ids = [r.id for r in recs]

    use_torch = method in ("attack_bert", "attack_bert_windowed", "tram_windowed")
    with single_thread_context(with_torch=use_torch):
        mem_before = get_process_memory_mb()
        tracemalloc.start()

        model_load_s = 0.0
        index_build_s = 0.0
        build_kind = "kb_index"
        query_mode = "all_alerts_direct"
        unique_measured = len(set(queries))

        if method == "tfidf":
            t0 = time.perf_counter()
            tf_ix = TfidfIndex(texts)
            index_build_s = time.perf_counter() - t0
            _, build_peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_after_build = get_process_memory_mb()
            query_fn: Callable[[str, Mapping[str, Any]], Any] = lambda q, _a: _rank(tf_ix.scores(q), ids)

        elif method == "bm25":
            t0 = time.perf_counter()
            bm_ix = BM25Index(texts)
            index_build_s = time.perf_counter() - t0
            _, build_peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_after_build = get_process_memory_mb()
            query_fn = lambda q, _a: _rank(bm_ix.scores(q), ids)

        elif method == "dahr":
            t0 = time.perf_counter()
            kb_ix = KBIndex(recs, list(field_dks))
            index_build_s = time.perf_counter() - t0
            _, build_peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_after_build = get_process_memory_mb()
            query_fn = lambda q, a: rank_dahr(kb_ix, q, dict(a), cfg_a)

        elif method in ("attack_bert", "attack_bert_windowed"):
            from sentence_transformers import SentenceTransformer
            from sentinelmesh_x.baselines.attack_bert import (
                DEFAULT_ATTACK_BERT_DIR,
                _EMBED_CACHE,
                AttackBertRetriever,
            )

            build_kind = "dense_corpus_embeddings"
            windowed = method == "attack_bert_windowed"
            t_load = time.perf_counter()
            ab_model = SentenceTransformer(
                str(DEFAULT_ATTACK_BERT_DIR), device="cpu", local_files_only=True
            )
            model_load_s = time.perf_counter() - t_load

            _EMBED_CACHE.clear()
            t0 = time.perf_counter()
            ab_ret = AttackBertRetriever(
                texts, ids, device="cpu", windowed=windowed, model=ab_model
            )
            index_build_s = time.perf_counter() - t0
            _, build_peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_after_build = get_process_memory_mb()
            query_fn = lambda q, _a: ab_ret.rank(q)

        elif method == "tram_windowed":
            from sentinelmesh_x.baselines.tram import TramClassifier

            build_kind = "model_load_only (no KB index)"
            t_load = time.perf_counter()
            tram = TramClassifier(max_length=512)
            model_load_s = time.perf_counter() - t_load
            index_build_s = 0.0
            _, build_peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_after_build = get_process_memory_mb()
            query_fn = lambda q, _a: tram.rank(q, windowed=True)

        else:
            tracemalloc.stop()
            raise ValueError(f"Unknown method: {method}")

        # Warm-up (tracemalloc is OFF during query timing to avoid CPython malloc-hook overhead)
        n_warm = min(warmup_count, len(queries))
        for i in range(n_warm):
            query_fn(queries[i], alerts[i])

        if method == "tram_windowed" and dedup_tram_unique_queries:
            query_mode = "unique_raw_queries_uncached_mapped_to_all_alerts"
            unique_qs = sorted(set(queries))
            lat_by_q: Dict[str, float] = {}
            t_wall0 = time.perf_counter()
            c0 = time.process_time()
            for idx_u, uq in enumerate(unique_qs):
                tq = time.perf_counter()
                query_fn(uq, alerts[0])
                lat_by_q[uq] = (time.perf_counter() - tq) * 1000.0
                if (idx_u + 1) % 25 == 0 or (idx_u + 1) == len(unique_qs):
                    print(
                        f"[A9b:{method}] unique queries {idx_u + 1}/{len(unique_qs)} "
                        f"({time.perf_counter() - t_wall0:.1f}s)",
                        flush=True,
                    )
            cpu_s = time.process_time() - c0
            wall_measured_s = time.perf_counter() - t_wall0
            lat_ms = [lat_by_q[q] for q in queries]
            wall_equiv_s = float(sum(lat_ms) / 1000.0)
        else:
            lat_ms = []
            t_wall0 = time.perf_counter()
            c0 = time.process_time()
            for idx_q, (q, a) in enumerate(zip(queries, alerts)):
                tq = time.perf_counter()
                query_fn(q, a)
                lat_ms.append((time.perf_counter() - tq) * 1000.0)
                if method.startswith("attack_bert") and ((idx_q + 1) % 100 == 0 or (idx_q + 1) == len(queries)):
                    print(
                        f"[A9b:{method}] queries {idx_q + 1}/{len(queries)} "
                        f"({time.perf_counter() - t_wall0:.1f}s)",
                        flush=True,
                    )
            cpu_s = time.process_time() - c0
            wall_measured_s = time.perf_counter() - t_wall0
            wall_equiv_s = wall_measured_s

        mem_after_queries = get_process_memory_mb()

        # Separate tracemalloc query-peak pass (outside timed loop)
        n_mem_probe = min(len(queries), 10 if use_torch else 200)
        tracemalloc.start()
        for q_m, a_m in zip(queries[:n_mem_probe], alerts[:n_mem_probe]):
            query_fn(q_m, a_m)
        _, query_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    threads_verified = (
        int(sys.modules["torch"].get_num_threads()) if "torch" in sys.modules else 1
    )
    peak_traced_bytes = max(build_peak_bytes, query_peak_bytes)
    q_stats = latency_summary_ms(lat_ms, wall_equiv_s)
    return {
        "section": "methods_834_primary",
        "method": method,
        "n_records": len(recs),
        "build_kind": build_kind,
        "model_load_s": float(model_load_s),
        "index_build_s": float(index_build_s),
        "total_setup_s": float(model_load_s + index_build_s),
        "query_mode": query_mode,
        "unique_queries": int(unique_measured),
        **q_stats,
        "wall_measured_s": float(wall_measured_s),
        "cpu_util": float(cpu_s / wall_measured_s) if wall_measured_s > 0 else 0.0,
        "tracemalloc_build_peak_MB": float(build_peak_bytes / 1e6),
        "tracemalloc_query_peak_MB": float(query_peak_bytes / 1e6),
        "tracemalloc_peak_MB": float(peak_traced_bytes / 1e6),
        "tracemalloc_peak_MiB": float(peak_traced_bytes / (1024.0 * 1024.0)),
        "rss_before_MB": float(mem_before["rss_MB"]),
        "rss_after_build_MB": float(mem_after_build["rss_MB"]),
        "rss_after_queries_MB": float(mem_after_queries["rss_MB"]),
        "peak_rss_MB": float(mem_after_queries["peak_rss_MB"]),
        "threads_verified": threads_verified,
    }


def measure_pipeline_throughput(
    benign_alerts: Sequence[Mapping[str, Any]],
    *,
    batch_sizes: Sequence[int] = PIPELINE_BATCH_SIZES,
    resources: Optional[Mapping[str, Any]] = None,
    warmup_count: int = 10,
) -> List[Dict[str, Any]]:
    """Measure SafePipeline throughput (both views + cal + gate + executor + audit) on benign alerts."""
    ensure_stock_templates_loaded()
    if resources is None:
        resources = build_pipeline_resources(REPO_ROOT)

    k_all_hash = resources["knowledge_sets"]["summary_k_all"]["sha256_non_empty_techniques"]
    out: List[Dict[str, Any]] = []

    with single_thread_context():
        for target_n in batch_sizes:
            if target_n > len(benign_alerts):
                raise ValueError(
                    f"Requested batch size {target_n} exceeds available benign alerts ({len(benign_alerts)})"
                )
            batch = benign_alerts[:target_n]
            tmp_dir = Path(tempfile.mkdtemp(prefix=f"smx_a9b_pipe_{target_n}_"))
            warm_audit = tmp_dir / "warm_audit.jsonl"
            run_audit = tmp_dir / "audit.jsonl"

            # Warmup pipeline first on separate audit file so run_audit starts clean at seq=0
            sp_warm = make_safe_pipeline(
                ix=resources["ix_k_all"],
                cfg=resources["cfg_track_a"],
                calibrator=resources["calibrator"],
                supported_techniques=resources["supported_25"],
                severity_by_technique=resources["severity_by_technique"],
                criticality_by_service=resources["criticality_by_service_prefixed"],
                kb_version=f"K_ALL:{k_all_hash[:12]}",
                audit_path=warm_audit,
            )
            for idx_w in range(min(warmup_count, len(batch))):
                sp_warm.process(batch[idx_w], f"warm-{idx_w}")

            sp = make_safe_pipeline(
                ix=resources["ix_k_all"],
                cfg=resources["cfg_track_a"],
                calibrator=resources["calibrator"],
                supported_techniques=resources["supported_25"],
                severity_by_technique=resources["severity_by_technique"],
                criticality_by_service=resources["criticality_by_service_prefixed"],
                kb_version=f"K_ALL:{k_all_hash[:12]}",
                audit_path=run_audit,
            )

            mem_before = get_process_memory_mb()
            lat_ms: List[float] = []
            route_counts = {"auto": 0, "analyst": 0, "admin": 0}

            # Keep tracemalloc OFF during timed loop to avoid Python malloc-hook overhead.
            t_wall0 = time.perf_counter()
            c0 = time.process_time()
            for idx_a, alert in enumerate(batch):
                ta = time.perf_counter()
                rec = sp.process(alert, f"benign-{target_n}-{idx_a}")
                lat_ms.append((time.perf_counter() - ta) * 1000.0)
                rt = str(rec.get("routing_decision", "admin"))
                route_counts[rt] = route_counts.get(rt, 0) + 1
                if (idx_a + 1) % 2000 == 0 or (idx_a + 1) == target_n:
                    elapsed = time.perf_counter() - t_wall0
                    print(
                        f"[A9b:pipeline n={target_n}] {idx_a + 1}/{target_n} "
                        f"({elapsed:.1f}s, {(idx_a + 1) / max(elapsed, 1e-6):.1f} alerts/s)",
                        flush=True,
                    )
            cpu_s = time.process_time() - c0
            wall_s = time.perf_counter() - t_wall0
            mem_after = get_process_memory_mb()

            # Separate small tracemalloc probe outside timed loop
            sp_mem = make_safe_pipeline(
                ix=resources["ix_k_all"],
                cfg=resources["cfg_track_a"],
                calibrator=resources["calibrator"],
                supported_techniques=resources["supported_25"],
                severity_by_technique=resources["severity_by_technique"],
                criticality_by_service=resources["criticality_by_service_prefixed"],
                kb_version=f"K_ALL:{k_all_hash[:12]}",
                audit_path=tmp_dir / "mem_audit.jsonl",
            )
            tracemalloc.start()
            for idx_m, alert_m in enumerate(batch[: min(target_n, 200)]):
                sp_mem.process(alert_m, f"mem-{target_n}-{idx_m}")
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            chain_ok, chain_info = verify_chain(run_audit)
            if not chain_ok or int(chain_info.get("last_seq", -1)) != target_n:
                raise RuntimeError(f"Audit chain verification failed for n={target_n}: {chain_info}")

            threads_verified = (
                int(sys.modules["torch"].get_num_threads()) if "torch" in sys.modules else 1
            )
            q_stats = latency_summary_ms(lat_ms, wall_s)
            out.append(
                {
                    "section": "full_pipeline_throughput",
                    "method": "safe_pipeline_k_all",
                    "n_records": int(len(resources["ix_k_all"].recs)),
                    "n_alerts": int(target_n),
                    "alerts_per_s": float(target_n / wall_s) if wall_s > 0 else 0.0,
                    **q_stats,
                    "cpu_util": float(cpu_s / wall_s) if wall_s > 0 else 0.0,
                    "tracemalloc_peak_MB": float(peak_bytes / 1e6),
                    "tracemalloc_peak_MiB": float(peak_bytes / (1024.0 * 1024.0)),
                    "rss_before_MB": float(mem_before["rss_MB"]),
                    "rss_after_MB": float(mem_after["rss_MB"]),
                    "peak_rss_MB": float(mem_after["peak_rss_MB"]),
                    "n_auto": int(route_counts["auto"]),
                    "n_analyst": int(route_counts["analyst"]),
                    "n_admin": int(route_counts["admin"]),
                    "audit_verified": bool(chain_ok),
                    "audit_last_seq": int(chain_info["last_seq"]),
                    "threads_verified": threads_verified,
                    "note": (
                        "Prefix slice in RUNS.json order; includes full + trusted retrieval views, "
                        "calibrator, PolicyEngine, SafeExecutor, and hash-chained AuditLog append."
                    ),
                }
            )
    return out


def measure_kb_scaling(
    base_raw_k_all: Sequence[Mapping[str, Any]],
    field_dks: Sequence[Any],
    primary_rows: Sequence[Mapping[str, Any]],
    cfg_a: DAHRConfig,
    *,
    scales: Sequence[int] = KB_SCALES,
    large_n_threshold: int = 5000,
    large_n_queries: int = 60,
    reps_small: int = 5,
    reps_large: int = 3,
    warmup_count: int = 5,
) -> List[Dict[str, Any]]:
    """Measure KB index build and query latency scaling up to 24,710 records (like m6)."""
    ensure_stock_templates_loaded()
    out: List[Dict[str, Any]] = []

    with single_thread_context():
        for scale in scales:
            scaled_raw = build_scaled_raw(base_raw_k_all, scale)
            tracemalloc.start()
            t0 = time.perf_counter()
            recs = make_records(scaled_raw, use_mitre_sigs=True)
            ix = KBIndex(recs, list(field_dks))
            build_s = time.perf_counter() - t0
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_build = get_process_memory_mb()

            n_rec = len(recs)
            sub = primary_rows if n_rec <= large_n_threshold else primary_rows[:large_n_queries]
            reps = reps_small if n_rec <= large_n_threshold else reps_large

            methods: Tuple[Tuple[str, Callable[[Mapping[str, Any]], Any]], ...] = (
                ("tfidf", lambda r, ix=ix: rank_tfidf(ix, str(r["queries"]["raw"]))),
                ("bm25", lambda r, ix=ix: rank_bm25(ix, str(r["queries"]["raw"]))),
                ("dahr", lambda r, ix=ix: rank_dahr(ix, str(r["queries"]["raw"]), r["alert"], cfg_a)),
            )
            for m_name, fn in methods:
                for r_w in sub[: min(warmup_count, len(sub))]:
                    fn(r_w)
                rep_runs: List[Dict[str, float]] = []
                for _ in range(reps):
                    lat: List[float] = []
                    c0 = time.process_time()
                    w0 = time.perf_counter()
                    for r in sub:
                        tq = time.perf_counter()
                        fn(r)
                        lat.append((time.perf_counter() - tq) * 1000.0)
                    wall = time.perf_counter() - w0
                    cpu_u = (time.process_time() - c0) / wall if wall > 0 else 0.0
                    rep_runs.append(
                        {
                            "p50": float(np.percentile(lat, 50)),
                            "p95": float(np.percentile(lat, 95)),
                            "p99": float(np.percentile(lat, 99)),
                            "throughput": float(len(sub) / wall) if wall > 0 else 0.0,
                            "cpu_util": float(cpu_u),
                        }
                    )
                mem_q = get_process_memory_mb()
                out.append(
                    {
                        "section": "kb_scaling",
                        "scale": int(scale),
                        "n_records": int(n_rec),
                        "records": int(n_rec),
                        "method": m_name,
                        "index_build_s": float(build_s),
                        "peak_index_MB_tracemalloc": float(peak_bytes / 1e6),
                        "peak_index_MiB_tracemalloc": float(peak_bytes / (1024.0 * 1024.0)),
                        "peak_rss_MB": float(mem_q["peak_rss_MB"]),
                        "rss_after_build_MB": float(mem_build["rss_MB"]),
                        "alerts_per_run": int(len(sub)),
                        "repetitions": int(reps),
                        "p50_ms": float(np.mean([x["p50"] for x in rep_runs])),
                        "p50_std_ms": float(np.std([x["p50"] for x in rep_runs])),
                        "p95_ms": float(np.mean([x["p95"] for x in rep_runs])),
                        "p95_std_ms": float(np.std([x["p95"] for x in rep_runs])),
                        "p99_ms": float(np.mean([x["p99"] for x in rep_runs])),
                        "p99_std_ms": float(np.std([x["p99"] for x in rep_runs])),
                        "throughput_qps": float(np.mean([x["throughput"] for x in rep_runs])),
                        "throughput_std_qps": float(np.std([x["throughput"] for x in rep_runs])),
                        "cpu_util": float(np.mean([x["cpu_util"] for x in rep_runs])),
                    }
                )
            print(f"[A9b:scaling] records={n_rec} done (build={build_s:.2f}s)", flush=True)
    return out


def _run_method_subprocess(
    method: str,
    payload_path: Path,
    out_path: Path,
) -> Dict[str, Any]:
    """Run one method benchmark inside a fresh isolated single-thread Python process."""
    if out_path.exists():
        return json.loads(out_path.read_text(encoding="utf-8"))

    env = dict(os.environ)
    for var in (
        "OMP_NUM_THREADS",
        "MKL_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
        "BLIS_NUM_THREADS",
    ):
        env[var] = "1"
    env["TOKENIZERS_PARALLELISM"] = "false"

    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker-task",
        f"method:{method}",
        "--worker-input",
        str(payload_path),
        "--worker-output",
        str(out_path),
    ]
    proc = subprocess.run(cmd, env=env, cwd=str(REPO_ROOT), check=True)
    if proc.returncode != 0 or not out_path.exists():
        raise RuntimeError(f"Worker failed for method={method}")
    return json.loads(out_path.read_text(encoding="utf-8"))


def _run_pipeline_subprocess(
    payload_path: Path,
    out_path: Path,
) -> List[Dict[str, Any]]:
    """Run full pipeline throughput benchmark in a fresh isolated single-thread subprocess."""
    if out_path.exists():
        return json.loads(out_path.read_text(encoding="utf-8"))

    env = dict(os.environ)
    for var in (
        "OMP_NUM_THREADS",
        "MKL_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
        "BLIS_NUM_THREADS",
    ):
        env[var] = "1"
    env["TOKENIZERS_PARALLELISM"] = "false"

    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker-task",
        "pipeline",
        "--worker-input",
        str(payload_path),
        "--worker-output",
        str(out_path),
    ]
    subprocess.run(cmd, env=env, cwd=str(REPO_ROOT), check=True)
    return json.loads(out_path.read_text(encoding="utf-8"))


def _run_scaling_subprocess(
    payload_path: Path,
    out_path: Path,
) -> List[Dict[str, Any]]:
    """Run KB scaling benchmark in a fresh isolated single-thread subprocess."""
    if out_path.exists():
        return json.loads(out_path.read_text(encoding="utf-8"))

    env = dict(os.environ)
    for var in (
        "OMP_NUM_THREADS",
        "MKL_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "VECLIB_MAXIMUM_THREADS",
        "BLIS_NUM_THREADS",
    ):
        env[var] = "1"
    env["TOKENIZERS_PARALLELISM"] = "false"

    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker-task",
        "scaling",
        "--worker-input",
        str(payload_path),
        "--worker-output",
        str(out_path),
    ]
    subprocess.run(cmd, env=env, cwd=str(REPO_ROOT), check=True)
    return json.loads(out_path.read_text(encoding="utf-8"))


def run_a9b_efficiency(
    *,
    dataset: Optional[LoadedDataset] = None,
    checkpoint_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Orchestrate all A9b single-thread benchmarks using clean isolated subprocesses."""
    t0 = time.perf_counter()
    ensure_stock_templates_loaded()
    if dataset is None:
        dataset = load_dataset(repo_root=REPO_ROOT, verify_checksums=True)

    p3_data = build_p3_rows(dataset=dataset, inject_stock_templates=True)
    primary_rows = p3_data["primary"]
    queries_834 = [str(r["queries"]["raw"]) for r in primary_rows]
    alerts_834 = [r["alert"] for r in primary_rows]
    benign_alerts = [
        alert
        for run in dataset.runs
        if run.run_type == "benign-only"
        for alert in run.alerts
    ]

    ks = build_knowledge_sets(REPO_ROOT)
    dks_k_all = [d for d in ks["dks_k_all"] if d.technique]
    raw_k_all = build_raw_from_knowledge(ks["dks_k_all"], corpus="corpus_full")
    cfg_a = load_track_a_dahr_config(REPO_ROOT)

    work_dir = Path(checkpoint_dir) if checkpoint_dir is not None else Path(tempfile.mkdtemp(prefix="smx_a9b_"))
    work_dir.mkdir(parents=True, exist_ok=True)
    payload_path = work_dir / "inputs.pkl"
    if not payload_path.exists():
        with payload_path.open("wb") as fh:
            pickle.dump(
                {
                    "raw_k_all": raw_k_all,
                    "dks_k_all": dks_k_all,
                    "queries_834": queries_834,
                    "alerts_834": alerts_834,
                    "primary_rows_min": [
                        {"queries": {"raw": str(r["queries"]["raw"])}, "alert": r["alert"]}
                        for r in primary_rows
                    ],
                    "benign_alerts": benign_alerts,
                    "cfg_a": cfg_a,
                },
                fh,
            )

    hw = collect_hardware_info()

    # 1. Per-method benchmarks in isolated 1-thread subprocesses
    method_rows: List[Dict[str, Any]] = []
    for method in METHOD_ORDER:
        print(f"[A9b] Running isolated benchmark for method={method}...", flush=True)
        m_out = work_dir / f"method_{method}.json"
        m_res = _run_method_subprocess(method, payload_path, m_out)
        method_rows.append(m_res)

    # 2. Full pipeline throughput on 1,000, 10,000, and 44,018 benign-only alerts
    print("[A9b] Running isolated SafePipeline throughput benchmark...", flush=True)
    pipe_rows = _run_pipeline_subprocess(payload_path, work_dir / "pipeline.json")

    # 3. KB scaling up to 24,710 records
    print("[A9b] Running isolated KB scaling benchmark (706 -> 24,710 records)...", flush=True)
    scaling_rows = _run_scaling_subprocess(payload_path, work_dir / "scaling.json")

    elapsed_s = time.perf_counter() - t0
    return {
        "metadata": {
            "analysis": "A9b_computational_cost",
            "status": "exploratory_post_p1_p6",
            "hardware": hw,
            "kb_baseline": {
                "name": "K_ALL",
                "n_records": len(raw_k_all),
                "n_field_rules": len(dks_k_all),
                "sha256_non_empty": ks["summary_k_all"]["sha256_non_empty_techniques"],
            },
            "primary_alerts_count": len(primary_rows),
            "benign_alerts_count": len(benign_alerts),
            "kb_scales": list(KB_SCALES),
            "pipeline_batch_sizes": list(PIPELINE_BATCH_SIZES),
            "elapsed_seconds": float(elapsed_s),
        },
        "methods_834_primary": method_rows,
        "full_pipeline_throughput": pipe_rows,
        "kb_scaling": scaling_rows,
    }


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8", newline="\n")


def write_a9b_outputs(res: Mapping[str, Any], results_dir: Path = RESULTS_DIR) -> None:
    """Persist A9b JSON and unified CSV summary to results_env2/."""
    _write_json(results_dir / "A9b_efficiency.json", res)

    fieldnames = [
        "section",
        "method",
        "n_records",
        "scale",
        "n_alerts",
        "n_queries",
        "unique_queries",
        "alerts_per_run",
        "repetitions",
        "build_kind",
        "model_load_s",
        "index_build_s",
        "total_setup_s",
        "p50_ms",
        "p50_std_ms",
        "p95_ms",
        "p95_std_ms",
        "p99_ms",
        "p99_std_ms",
        "mean_ms",
        "wall_s",
        "wall_measured_s",
        "throughput_qps",
        "throughput_std_qps",
        "alerts_per_s",
        "cpu_util",
        "tracemalloc_build_peak_MB",
        "tracemalloc_query_peak_MB",
        "tracemalloc_peak_MB",
        "peak_index_MB_tracemalloc",
        "rss_before_MB",
        "rss_after_build_MB",
        "rss_after_queries_MB",
        "rss_after_MB",
        "peak_rss_MB",
        "n_auto",
        "n_analyst",
        "n_admin",
        "audit_verified",
        "query_mode",
        "note",
    ]

    all_rows = (
        list(res["methods_834_primary"])
        + list(res["full_pipeline_throughput"])
        + list(res["kb_scaling"])
    )
    csv_path = results_dir / "A9b_efficiency.csv"
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in all_rows:
            writer.writerow({k: row.get(k) for k in fieldnames})


def _worker_entry(task: str, input_path: Path, output_path: Path) -> int:
    with input_path.open("rb") as fh:
        payload = pickle.load(fh)

    if task.startswith("method:"):
        method = task.split(":", 1)[1]
        res = measure_method_in_process(
            method,
            raw_k_all=payload["raw_k_all"],
            field_dks=payload["dks_k_all"],
            queries=payload["queries_834"],
            alerts=payload["alerts_834"],
            cfg_a=payload["cfg_a"],
        )
        _write_json(output_path, res)
        return 0

    if task == "pipeline":
        res = measure_pipeline_throughput(payload["benign_alerts"])
        _write_json(output_path, res)
        return 0

    if task == "scaling":
        res = measure_kb_scaling(
            payload["raw_k_all"],
            payload["dks_k_all"],
            payload["primary_rows_min"],
            payload["cfg_a"],
        )
        _write_json(output_path, res)
        return 0

    raise ValueError(f"Unknown worker task: {task}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run exploratory A9b computational cost benchmark.")
    parser.add_argument("--results-dir", type=Path, default=RESULTS_DIR, help="Output directory.")
    parser.add_argument("--checkpoint-dir", type=Path, default=None, help="Optional checkpoint directory.")
    parser.add_argument("--worker-task", type=str, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--worker-input", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--worker-output", type=Path, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.worker_task is not None:
        if args.worker_input is None or args.worker_output is None:
            raise SystemExit("--worker-input and --worker-output are required with --worker-task")
        return _worker_entry(args.worker_task, args.worker_input, args.worker_output)

    res = run_a9b_efficiency(checkpoint_dir=args.checkpoint_dir)
    write_a9b_outputs(res, results_dir=args.results_dir)
    print(
        f"[A9b] Done in {res['metadata']['elapsed_seconds']:.1f}s: "
        f"methods={len(res['methods_834_primary'])}, "
        f"pipeline={len(res['full_pipeline_throughput'])}, "
        f"scaling={len(res['kb_scaling'])}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
