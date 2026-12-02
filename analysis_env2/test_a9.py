"""Unit tests for A9a (ablation, factorial, OAT sensitivity, calibration ablation) and A9b timing harness."""

from __future__ import annotations

import ast
import csv
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.calibration import Calibrator  # noqa: E402
from sentinelmesh_x.retrieval import DAHRConfig, dahr_combine, dahr_components, rank_dahr  # noqa: E402

from analysis_env2.a9a_ablation import (  # noqa: E402
    RawFusedScoreCalibrator,
    a9a_metric_matrix,
    build_component_variants,
    build_factorial_variants,
    build_sensitivity_variants,
    effective_weights,
    precompute_components,
    ranks_for_config,
    summarize_with_paired_diff,
)
from analysis_env2.a9b_efficiency import (  # noqa: E402
    _run_method_subprocess,
    build_scaled_raw,
    collect_hardware_info,
    latency_summary_ms,
    measure_kb_scaling,
    measure_method_in_process,
    measure_pipeline_throughput,
    write_a9b_outputs,
)
from analysis_env2.dataset import load_dataset  # noqa: E402
from analysis_env2.kb_builder import build_knowledge_sets, build_raw_from_knowledge, make_index_from_knowledge  # noqa: E402
from analysis_env2.p3_metrics import ENVS, load_frozen_dahr_configs  # noqa: E402
from analysis_env2.p3_rows import build_p3_rows  # noqa: E402
from analysis_env2.pipeline_a8c import (  # noqa: E402
    FrozenPipelineEvaluator,
    build_service_criticality_map,
    build_severity_by_technique,
    make_safe_pipeline,
    study_25_techniques,
)


def test_a9a_variant_builders_and_effective_weights() -> None:
    cfg = load_frozen_dahr_configs(REPO_ROOT)["track_a"]
    comp = build_component_variants(cfg)
    assert [c["variant"] for c in comp] == [
        "full_frozen",
        "- field matching",
        "- TF-IDF",
        "- BM25",
        "- hierarchy",
        "- adaptive weights",
        "- generated knowledge (MITRE-only KB)",
    ]

    fact = build_factorial_variants(cfg)
    assert len(fact) == 15
    masks = {item["channels_mask"] for item in fact}
    assert len(masks) == 15
    assert "0000" not in masks
    assert "1111" in masks
    # 1110 turns off hierarchy -> matches full frozen effective weights
    item_1110 = next(x for x in fact if x["channels_mask"] == "1110")
    assert effective_weights(item_1110["cfg"]) == pytest.approx(effective_weights(cfg))
    # 0001 enables only hierarchy with w_h=0.15 -> normalized to 1.0
    item_0001 = next(x for x in fact if x["channels_mask"] == "0001")
    assert effective_weights(item_0001["cfg"]) == pytest.approx((0.0, 0.0, 0.0, 1.0))

    sens = build_sensitivity_variants(cfg)
    assert len(sens) == 33
    for param in ("w_f", "w_s", "w_b"):
        vals = [x["sweep_value"] for x in sens if x["sweep_param"] == param]
        assert vals == [round(0.1 * k, 1) for k in range(11)]


def test_a9a_full_config_reproduces_p3_dahr_metrics_and_cis_exactly() -> None:
    ds = load_dataset(verify_checksums=False)
    p3_data = build_p3_rows(ds, inject_stock_templates=True)
    primary_rows = p3_data["primary"]
    truths = [str(r["truth"]) for r in primary_rows]
    cfg_a = load_frozen_dahr_configs(REPO_ROOT)["track_a"]
    ks = build_knowledge_sets(REPO_ROOT)

    p3_csv = list(csv.DictReader((REPO_ROOT / "results_env2" / "P3_metrics.csv").open(encoding="utf-8")))

    for kb_name, dks in (("K_ALL", ks["dks_k_all"]), ("K_DESIGNATED", ks["dks_k_designated"])):
        ix = make_index_from_knowledge(dks, corpus="corpus_full", with_field=True)
        comps = precompute_components(primary_rows, ix, top_ms=(cfg_a.top_m,))
        ranks = ranks_for_config(comps, truths, cfg_a)
        mat = a9a_metric_matrix(ranks)

        # Also verify direct rank_dahr matches dahr_components + dahr_combine on probe rows
        for idx in (0, 100, 500):
            r = primary_rows[idx]
            assert dahr_combine(comps[idx], cfg_a).ids == rank_dahr(ix, r["queries"]["raw"], r["alert"], cfg_a).ids

        for env in (*ENVS, "POOLED"):
            idxs = list(range(len(primary_rows))) if env == "POOLED" else [i for i, r in enumerate(primary_rows) if r["env"] == env]
            sub_rows = [primary_rows[i] for i in idxs]
            res = summarize_with_paired_diff(mat[idxs], mat[idxs], sub_rows, env)
            p3_row = next(
                x
                for x in p3_csv
                if x["row_set"] == "PRIMARY"
                and x["filter"] == "all_rows"
                and x["track"] == "A"
                and x["kb"] == kb_name
                and x["form"] == "raw"
                and x["method"] == "dahr"
                and x["env"] == env
            )
            for m_name in ("P@1", "R@5", "MRR", "nDCG@5"):
                assert res[m_name] == pytest.approx(float(p3_row[m_name]), abs=1e-12)
                ci_p3 = ast.literal_eval(p3_row[f"{m_name}_ci95"])
                assert res[f"{m_name}_ci95"] == pytest.approx(ci_p3, abs=1e-12)
                assert res[f"{m_name}_diff"] == pytest.approx(0.0, abs=1e-12)
                assert res[f"{m_name}_diff_ci95"] == pytest.approx([0.0, 0.0], abs=1e-12)


def test_raw_fused_score_calibrator_matches_safe_pipeline_process() -> None:
    ds = load_dataset(verify_checksums=False)
    ks = build_knowledge_sets(REPO_ROOT)
    ix = make_index_from_knowledge(ks["dks_k_all"], corpus="corpus_full", with_field=True)
    cfg_a = load_frozen_dahr_configs(REPO_ROOT)["track_a"]
    sev = build_severity_by_technique(ds.ground_truth)
    crit = build_service_criticality_map(ds.ground_truth, include_env_prefixes=True)
    sup25 = study_25_techniques(REPO_ROOT)
    raw_cal = RawFusedScoreCalibrator()

    ev = FrozenPipelineEvaluator(
        ix=ix,
        cfg=cfg_a,
        calibrator=raw_cal,
        supported_techniques=sup25,
        severity_by_technique=sev,
        criticality_by_service=crit,
    )
    sp = make_safe_pipeline(
        ix=ix,
        cfg=cfg_a,
        calibrator=raw_cal,
        supported_techniques=sup25,
        severity_by_technique=sev,
        criticality_by_service=crit,
        kb_version="K_ALL",
    )
    sample_alerts = [r.alerts[0] for r in ds.runs[:4] if r.alerts]
    for i, alert in enumerate(sample_alerts):
        got = ev.evaluate_alert(alert)
        ref = sp.process(alert, f"raw-test-{i}")
        assert got["predicted_technique"] == ref["predicted_technique"]
        assert got["confidence"] == pytest.approx(ref["confidence"], abs=1e-12)
        assert got["routing_decision"] == ref["routing_decision"]
        assert got["decision_reason"] == ref["decision_reason"]


def test_a9b_hardware_scaling_and_timing_harness(tmp_path: Path) -> None:
    hw = collect_hardware_info()
    assert hw["threads_configured"] == 1
    assert hw["torch_num_threads"] == 1
    assert hw["gpu_used"] is False
    assert hw["ram_total_MB"] > 0
    assert hw["physical_cores"] >= 1
    assert hw["logical_cores"] >= hw["physical_cores"]
    assert isinstance(hw["cpu_model"], str) and len(hw["cpu_model"]) > 0

    ls = latency_summary_ms([1.0, 2.0, 3.0, 4.0, 5.0], wall_s=0.5)
    assert ls["n_queries"] == 5
    assert ls["p50_ms"] == pytest.approx(3.0)
    assert ls["p95_ms"] == pytest.approx(4.8)
    assert ls["throughput_qps"] == pytest.approx(10.0)

    ks = build_knowledge_sets(REPO_ROOT)
    dks_k_all = [d for d in ks["dks_k_all"] if d.technique]
    raw_k_all = build_raw_from_knowledge(ks["dks_k_all"], corpus="corpus_full")
    scaled2 = build_scaled_raw(raw_k_all, 2)
    assert len(scaled2) == 2 * len(raw_k_all)
    assert len({r["id"] for r in scaled2}) == len(scaled2)

    ds = load_dataset(verify_checksums=False)
    p3 = build_p3_rows(ds, inject_stock_templates=True)
    sub_rows = p3["primary"][:8]
    queries = [str(r["queries"]["raw"]) for r in sub_rows]
    alerts = [r["alert"] for r in sub_rows]
    cfg_a = load_frozen_dahr_configs(REPO_ROOT)["track_a"]

    for m in ("tfidf", "bm25", "dahr"):
        m_res = measure_method_in_process(
            m,
            raw_k_all=raw_k_all,
            field_dks=dks_k_all,
            queries=queries,
            alerts=alerts,
            cfg_a=cfg_a,
            warmup_count=2,
        )
        assert m_res["threads_verified"] == 1
        assert m_res["n_queries"] == 8
        assert m_res["index_build_s"] > 0.0
        assert m_res["p50_ms"] > 0.0
        assert m_res["p95_ms"] >= m_res["p50_ms"]
        assert m_res["tracemalloc_peak_MB"] > 0.0
        assert m_res["peak_rss_MB"] > 0.0

    # Test isolated worker subprocess path
    payload_path = tmp_path / "inputs.pkl"
    with payload_path.open("wb") as fh:
        pickle.dump(
            {
                "raw_k_all": raw_k_all,
                "dks_k_all": dks_k_all,
                "queries_834": queries,
                "alerts_834": alerts,
                "primary_rows_min": [{"queries": {"raw": q}, "alert": a} for q, a in zip(queries, alerts)],
                "benign_alerts": alerts,
                "cfg_a": cfg_a,
            },
            fh,
        )
    sub_res = _run_method_subprocess("tfidf", payload_path, tmp_path / "tfidf.json")
    assert sub_res["threads_verified"] == 1
    assert sub_res["n_queries"] == 8

    # Test KB scaling helper on scales (1, 2)
    sc_rows = measure_kb_scaling(
        raw_k_all,
        dks_k_all,
        sub_rows,
        cfg_a,
        scales=(1, 2),
        reps_small=2,
        warmup_count=1,
    )
    assert len(sc_rows) == 6
    assert {r["n_records"] for r in sc_rows} == {706, 1412}

    # Test pipeline throughput helper on 5 alerts with fast minimal Calibrator
    ix_k_all = make_index_from_knowledge(ks["dks_k_all"], corpus="corpus_full", with_field=True)
    cal = Calibrator().fit([[0.5] * 9, [0.9] * 9, [0.2] * 9, [0.8] * 9], [1, 1, 0, 1])
    sev = build_severity_by_technique(ds.ground_truth)
    crit = build_service_criticality_map(ds.ground_truth, include_env_prefixes=True)
    fake_resources = {
        "ix_k_all": ix_k_all,
        "cfg_track_a": cfg_a,
        "calibrator": cal,
        "supported_25": study_25_techniques(REPO_ROOT),
        "severity_by_technique": sev,
        "criticality_by_service_prefixed": crit,
        "knowledge_sets": ks,
    }
    benign_sample = [a for r in ds.runs if r.run_type == "benign-only" for a in r.alerts][:12]
    pipe_res = measure_pipeline_throughput(
        benign_sample, batch_sizes=(5,), resources=fake_resources, warmup_count=2
    )
    assert len(pipe_res) == 1
    assert pipe_res[0]["n_alerts"] == 5
    assert pipe_res[0]["alerts_per_s"] > 0.0
    assert pipe_res[0]["audit_verified"] is True
    assert pipe_res[0]["audit_last_seq"] == 5

    # Test output writer format
    fake_bundle = {
        "metadata": {"hardware": hw},
        "methods_834_primary": [sub_res],
        "full_pipeline_throughput": pipe_res,
        "kb_scaling": sc_rows,
    }
    write_a9b_outputs(fake_bundle, results_dir=tmp_path / "res")
    assert (tmp_path / "res" / "A9b_efficiency.json").exists()
    assert (tmp_path / "res" / "A9b_efficiency.csv").exists()
