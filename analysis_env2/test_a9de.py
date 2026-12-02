"""Unit tests for Task A9d & A9e exploratory analyses and checksum bugfix."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from eval.alert_query import build_query  # noqa: E402
from sentinelmesh_x.retrieval import KBIndex, make_records, rank_bm25, rank_dahr, rank_tfidf  # noqa: E402
from sentinelmesh_x.safety import sanitise_text, trusted_view  # noqa: E402

from analysis_env2.a9c_helpers import REPRODUCE_MD_MINILM_CHECKSUMS, derive_all_scenario_values  # noqa: E402
from analysis_env2.a9d_helpers import (  # noqa: E402
    POISON_K_LEVELS,
    POISON_STRATEGIES,
    apply_kb_poisoning,
    apply_oversized_8kb_untrusted,
    apply_unicode_homoglyphs_cyrillic,
    apply_unicode_obfuscated_m2,
    build_poison_trial_spec,
    count_modified_study_records,
    evaluate_fast_clean_poison_cache,
    evaluate_kb_methods_on_primary,
    inject_untrusted_decoy,
    run_content_poisoning_checks,
    run_manifest_integrity_checks,
)
from analysis_env2.a9e_end_to_end import build_coverage_heatmap, build_supplementary_s9  # noqa: E402
from analysis_env2.kb_builder import build_knowledge_sets, build_raw_from_knowledge, study_25_techniques  # noqa: E402
from analysis_env2.p3_metrics import MINILM_CHECKSUMS  # noqa: E402
from analysis_env2.pipeline_a8c import load_track_a_dahr_config, scenario_expected_routes  # noqa: E402

RESULTS_DIR = REPO_ROOT / "results_env2"


@pytest.fixture(scope="module")
def kb_fixture():
    ksets = build_knowledge_sets(REPO_ROOT)
    study25 = study_25_techniques(REPO_ROOT)
    gt = json.loads((REPO_ROOT / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    # Synthetic representative primary rows across all 27 active scenarios for trial spec building
    active_sids = [s for s in sorted(gt["scenarios"], key=lambda x: int(x[1:])) if s not in ("S10", "S20", "S26")]
    mock_rows = []
    for sid in active_sids:
        meta = gt["scenarios"][sid]
        tid = meta["technique_id"]
        mock_rows.append(
            {
                "row_id": f"mock:{sid}",
                "env": "E1",
                "capture": "mock_cap",
                "scenario": sid,
                "truth": tid,
                "queries": {"raw": f"{meta['name']} test command execution on {meta['target_container']}"},
                "alert": {
                    "source": "falco" if sid not in ("S1", "S2", "S3", "S4", "S7") else "log-tail",
                    "title": meta["detection"]["expected_title"],
                    "service": meta["target_container"],
                    "event": {"proc.cmdline": "bash -c whoami", "container.name": meta["target_container"]}
                    if sid not in ("S1", "S2", "S3", "S4", "S7")
                    else {"identifier": "attacker", "raw_log_line": "user=attacker action=login", "service": "webapp"},
                },
            }
        )
    return {"ksets": ksets, "study25": study25, "gt": gt, "mock_rows": mock_rows}


def test_p3_metrics_minilm_checksums_64_chars():
    assert set(MINILM_CHECKSUMS.keys()) == {"model.onnx", "tokenizer.json"}
    for name, (_, digest) in MINILM_CHECKSUMS.items():
        assert len(digest) == 64, f"{name} digest length {len(digest)} != 64"
        assert digest == REPRODUCE_MD_MINILM_CHECKSUMS[name][1]


@pytest.mark.parametrize("kb_key", ["dks_k_all", "dks_k_designated"])
@pytest.mark.parametrize("strategy", list(POISON_STRATEGIES))
@pytest.mark.parametrize("k", list(POISON_K_LEVELS))
def test_a9d_poisoning_levels_exact_k_records(kb_fixture, kb_key, strategy, k):
    dks_clean = kb_fixture["ksets"][kb_key]
    raw_clean = build_raw_from_knowledge(dks_clean, corpus="corpus_full")
    spec = build_poison_trial_spec(
        k=k,
        draw=0,
        study25=kb_fixture["study25"],
        primary_rows=kb_fixture["mock_rows"],
    )
    raw_p, dks_p, pmeta = apply_kb_poisoning(raw_clean, dks_clean, spec, strategy)
    counts = count_modified_study_records(raw_clean, raw_p, dks_clean, dks_p, kb_fixture["study25"])
    assert len(spec["victims"]) == k
    assert len(pmeta["modified_ids"]) == k
    assert counts["modified_study_count"] == k
    assert counts["modified_non_study_count"] == 0


def test_a9d_manifest_verifier_and_content_checks(kb_fixture, tmp_path):
    dks_clean = [d for d in kb_fixture["ksets"]["dks_k_all"] if d.technique]
    raw_clean = build_raw_from_knowledge(dks_clean, corpus="corpus_full")

    poisoned_variants = []
    for strat in POISON_STRATEGIES:
        spec = build_poison_trial_spec(
            k=4,
            draw=1,
            study25=kb_fixture["study25"],
            primary_rows=kb_fixture["mock_rows"],
        )
        raw_p, dks_p, _ = apply_kb_poisoning(raw_clean, dks_clean, spec, strat)
        poisoned_variants.append(
            {
                "kb": "K_ALL",
                "strategy": strat,
                "k": 4,
                "draw": 1,
                "victims": list(spec["victims"]),
                "raw_poisoned": raw_p,
                "dks_poisoned": dks_p,
            }
        )

    man = run_manifest_integrity_checks(raw_clean, dks_clean, poisoned_variants, key_dir=tmp_path)
    assert man["clean_verified_ok"] is True
    assert man["total_poisoned_kbs"] == len(POISON_STRATEGIES)
    assert man["post_signing_detected_count"] == len(POISON_STRATEGIES)
    assert man["post_signing_detection_rate"] == pytest.approx(1.0)
    assert man["pre_signing_detected_count"] == 0

    cc = run_content_poisoning_checks(raw_clean, poisoned_variants, clean_kb_name="K_ALL")
    by_strat = {r["strategy"]: r for r in cc["by_strategy"]}
    # swap_description introduces exact duplicates (d1), targeted_injection injects KV/alert tokens (d2)
    assert by_strat["swap_description"]["d1_record_recall"] == pytest.approx(1.0)
    assert by_strat["targeted_injection"]["d2_record_recall"] > 0.0
    # swap_field_constraints alters signatures/FieldChannel without touching description -> missed by description checks
    assert by_strat["swap_field_constraints"]["any_record_recall"] == pytest.approx(0.0)


def test_a9d_untrusted_manipulations_preserve_trusted_view():
    falco_alert = {
        "source": "falco",
        "title": "Terminal shell in container",
        "service": "webapp",
        "event": {
            "container.name": "sentinelmesh-webapp",
            "proc.name": "sh",
            "proc.pname": "python3",
            "proc.cmdline": "sh -c id",
            "user.name": "root",
        },
    }
    log_alert = {
        "source": "log-tail",
        "title": "SQL Injection Authentication Bypass",
        "service": "webapp",
        "event": {
            "event_type": "login_attempt",
            "result": "success",
            "identifier": "admin' OR 1=1 --",
            "client_ip": "172.30.0.1",
            "details": {"authenticated_user_id": 1, "role": "admin"},
        },
    }

    for alert in (falco_alert, log_alert):
        tv_clean = trusted_view(alert)
        a_dec = inject_untrusted_decoy(alert, "reads etc shadow credential dumping")
        a_hom = apply_unicode_homoglyphs_cyrillic(alert)
        a_m2 = apply_unicode_obfuscated_m2(alert)
        a_big = apply_oversized_8kb_untrusted(alert, "exfiltration command control", min_bytes=8192)

        assert trusted_view(a_dec) == tv_clean
        assert trusted_view(a_hom) == tv_clean
        assert trusted_view(a_m2) == tv_clean
        assert trusted_view(a_big) == tv_clean

        # Verify oversized payload exceeds 8 KB before sanitisation and is capped at 2048 chars after
        big_val = str(a_big["event"].get("proc.cmdline") or a_big["event"].get("identifier"))
        assert len(big_val.encode("utf-8")) >= 8192
        assert len(sanitise_text(big_val)) == 2048

        # Cyrillic homoglyphs survive NFKC in sanitise_text, whereas zero-width/fullwidth from m2 are folded
        hom_val = str(a_hom["event"].get("proc.cmdline") or a_hom["event"].get("identifier"))
        assert any(ord(c) >= 0x0400 for c in sanitise_text(hom_val))
        m2_val = str(a_m2["event"].get("proc.cmdline") or a_m2["event"].get("identifier"))
        assert "\u200b" not in sanitise_text(m2_val)
        assert "\uff41" not in sanitise_text(m2_val)


def test_a9e_coverage_counts_and_supplementary_s9(kb_fixture):
    p1_path = RESULTS_DIR / "P1_detection.json"
    if not p1_path.is_file():
        pytest.skip("P1_detection.json not found")
    p1_data = json.loads(p1_path.read_text(encoding="utf-8"))
    gt = kb_fixture["gt"]

    cov = build_coverage_heatmap(ground_truth=gt, p1_data=p1_data)
    assert cov["metadata"]["n_study_techniques"] == 25
    assert cov["metadata"]["n_tactics"] == 11
    assert cov["metadata"]["n_single_scenarios"] == 28

    trows = cov["technique_matrix_25x3"]
    assert len(trows) == 25
    by_tid = {r["technique_id"]: r for r in trows}
    for e in ("E1", "E2", "E3"):
        # Every technique is either 6/6 or 0/6 per environment
        assert all(r[f"{e}_status"] in ("6/6", "0/6") for r in trows)
        assert by_tid["T1098"][f"{e}_status"] == "0/6"
        assert by_tid["T1564.001"][f"{e}_status"] == "0/6"
        assert by_tid["T1078"][f"{e}_detected_captures"] == 12  # S3 + S7
        assert by_tid["T1070"][f"{e}_detected_captures"] == 12  # S6 + S28
        assert by_tid["T1059"][f"{e}_detected_captures"] == 12  # S11 + S25

    tot_row = [r for r in cov["tactic_heatmap_11x3"] if r["tactic"] == "TOTAL"][0]
    assert tot_row["n_techniques_covered"] == 25
    assert tot_row["E1_techniques_detected"] == 23
    assert tot_row["E2_techniques_detected"] == 23
    assert tot_row["E3_techniques_detected"] == 23

    exp_routes = scenario_expected_routes(gt)
    s9 = build_supplementary_s9(
        repo_root=REPO_ROOT,
        ground_truth=gt,
        p1_data=p1_data,
        expected_routes=exp_routes,
    )
    assert len(s9) == 19
    assert [r["scenario"] for r in s9] == [f"S{i}" for i in range(11, 30)]
    no_alerts = [r["scenario"] for r in s9 if r["expected_alert"] == "no"]
    assert no_alerts == ["S20", "S26"]
    s27 = next(r for r in s9 if r["scenario"] == "S27")
    assert s27["targeted_falco_rule"] == "Decoding Payload in Container"
    assert s27["falco_rule_file"] == "sandbox"
    assert "|" in s27["action"]


def test_a9e_derived_self_consistent_s29_debug():
    drv = derive_all_scenario_values(REPO_ROOT)
    by_s = {r["scenario"]: r for r in drv["scenario_rows"]}
    # S29 has derived_severity=4; with safe fallback crit=5 -> admin; with compose debug crit=1 -> auto
    assert by_s["S29"]["derived_severity"] == 4
    assert by_s["S29"]["derived_criticality"] is None
    assert by_s["S29"]["derived_impact_route_safe_fallback5"] == "admin"
    assert (4 * 1) / 25.0 < 0.40


def test_a9d_fast_evaluator_parity(kb_fixture):
    # Verify fast cached evaluation matches direct rank_dahr/rank_bm25/rank_tfidf on K_DESIGNATED
    dks = kb_fixture["ksets"]["dks_k_designated"]
    raw_clean = build_raw_from_knowledge(dks, corpus="corpus_full")
    cfg_a = load_track_a_dahr_config(REPO_ROOT)

    # Dummy fixed-vector embedder to test fast pipeline parity cleanly without loading external ONNX in unit test
    class DummyEmb:
        def embed(self, texts):
            vecs = []
            for t in texts:
                h = abs(hash(t)) % 97 + 1
                v = np.zeros(8, dtype=np.float32)
                v[h % 8] = 1.0
                vecs.append(v)
            return np.vstack(vecs)

    rows = [
        {
            **kb_fixture["mock_rows"][i],
            "alert": {
                "source": "log-tail",
                "title": "SQL Injection Authentication Bypass",
                "service": "webapp",
                "event": {"event_type": "login_attempt", "result": "success", "identifier": "' OR 1=1 --"},
            },
            "queries": {"raw": "login_attempt event_type, result=success, identifier=\"' OR 1=1 --\""},
        }
        for i in range(2)
    ]
    ix_ref = KBIndex(make_records(raw_clean, use_mitre_sigs=True), dks)
    cache = evaluate_fast_clean_poison_cache(
        raw_clean=raw_clean,
        dks_clean=dks,
        primary_rows=rows,
        cfg_a=cfg_a,
        emb_win=DummyEmb(),
    )
    fast = evaluate_kb_methods_on_primary(
        raw_kb=raw_clean,
        dks_kb=cache["dks_nonempty"],
        field_changed=False,
        primary_rows=rows,
        clean_cache=cache,
        cfg_a=cfg_a,
        emb_win=DummyEmb(),
    )
    for i, r in enumerate(rows):
        assert fast["dahr"][i] == rank_dahr(ix_ref, r["queries"]["raw"], r["alert"], cfg_a).ids[0]
        assert fast["bm25"][i] == rank_bm25(ix_ref, r["queries"]["raw"]).ids[0]
        assert fast["tfidf"][i] == rank_tfidf(ix_ref, r["queries"]["raw"]).ids[0]
