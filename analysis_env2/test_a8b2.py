"""Unit tests for A8b-2: bootstrap seed determinism, LOTO knowledge removal, McNemar/Holm, and Predictions 1 & 2."""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.data import clean_record, load_corpus  # noqa: E402
from sentinelmesh_x.retrieval import DAHRConfig, make_records, rank_dahr  # noqa: E402

from analysis_env2.kb_builder import build_knowledge_sets  # noqa: E402
from analysis_env2.p3_metrics import (  # noqa: E402
    check_minilm_onnx_available,
    load_frozen_dahr_configs,
    metric_matrix_from_ranks,
    rank_from_tram_subseq_probs,
)
from analysis_env2.p4_loto import build_loto_index_for_technique  # noqa: E402
from analysis_env2.predictions_a8b import evaluate_predictions_1_and_2  # noqa: E402
from analysis_env2.stats_utils import (  # noqa: E402
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    exact_mcnemar,
    holm_bonferroni,
    one_way_cluster_bootstrap_matrix,
    two_way_cluster_bootstrap,
    two_way_cluster_bootstrap_matrix,
)


def test_two_way_and_one_way_bootstrap_seed_determinism() -> None:
    vals = np.array([1.0, 0.0, 1.0, 1.0, 0.0, 0.5, 1.0, 0.0, 0.25, 1.0, 0.0, 1.0])
    ca = ["E1", "E1", "E1", "E1", "E2", "E2", "E2", "E2", "E3", "E3", "E3", "E3"]
    cb = ["S1", "S2", "S1", "S2", "S1", "S2", "S1", "S2", "S1", "S2", "S1", "S2"]

    lo1, hi1 = two_way_cluster_bootstrap(vals, ca, cb, seed=BOOT_SEED_DEFAULT, draws=500)
    lo2, hi2 = two_way_cluster_bootstrap(vals, ca, cb, seed=BOOT_SEED_DEFAULT, draws=500)
    assert (lo1, hi1) == (lo2, hi2)
    assert 0.0 <= lo1 <= hi1 <= 1.0

    # Matrix form column 0 must match scalar form identically for the same seed.
    mat = metric_matrix_from_ranks([1, 3, 1, 1, 7, 2, 1, 9, 4, 1, 8, 1])
    mat_boot_a = two_way_cluster_bootstrap_matrix(mat, ca, cb, seed=BOOT_SEED_DEFAULT, draws=500)
    mat_boot_b = two_way_cluster_bootstrap_matrix(mat, ca, cb, seed=BOOT_SEED_DEFAULT, draws=500)
    assert mat_boot_a["ci95"] == mat_boot_b["ci95"]
    lo_col0, hi_col0 = two_way_cluster_bootstrap(mat[:, 0], ca, cb, seed=BOOT_SEED_DEFAULT, draws=500)
    assert mat_boot_a["ci95"][0] == [lo_col0, hi_col0]

    # Permutation invariance when cluster labels are identical
    perm = np.array([5, 0, 11, 2, 8, 1, 7, 4, 9, 3, 10, 6])
    mat_perm = two_way_cluster_bootstrap_matrix(
        mat[perm], [ca[i] for i in perm], [cb[i] for i in perm], seed=BOOT_SEED_DEFAULT, draws=500
    )
    assert np.allclose(mat_boot_a["ci95"], mat_perm["ci95"], atol=1e-12)

    # One-way technique bootstrap determinism and permutation invariance
    techs = ["T1059", "T1059", "T1078", "T1078", "T1190", "T1190", "T1110", "T1110", "T1485", "T1485", "T1611", "T1611"]
    ow1 = one_way_cluster_bootstrap_matrix(mat, techs, seed=BOOT_SEED_DEFAULT, draws=500)
    ow2 = one_way_cluster_bootstrap_matrix(
        mat[perm], [techs[i] for i in perm], seed=BOOT_SEED_DEFAULT, draws=500
    )
    assert np.allclose(ow1["ci95"], ow2["ci95"], atol=1e-12)
    assert BOOT_DRAWS_DEFAULT == 4000


def test_p4_loto_removes_all_field_and_kb_knowledge_for_held_out_technique() -> None:
    ks = build_knowledge_sets(REPO_ROOT)
    k_all_dks = [d for d in ks["dks_k_all"] if d.technique]
    mitre_text_by_id = {
        r.id: r.text
        for r in make_records(
            [clean_record(raw) for raw in load_corpus("corpus_full")],
            use_mitre_sigs=True,
        )
    }

    # T1059 has multiple rules across S11 and S25; LOTO must remove ALL of them.
    target = "T1059"
    ix_loto, removed = build_loto_index_for_technique(
        k_all_dks,
        target,
        corpus="corpus_full",
        clean_mitre_text_by_id=mitre_text_by_id,
    )
    assert len(removed) >= 2
    assert all(d.technique == target for d in removed)

    # FieldChannel must produce 0 constraints / score for T1059
    probe_alert = {
        "title": "Terminal shell in container",
        "source": "falco",
        "event": {"proc.name": "sh", "container.id": "abc123", "proc.tty": 0},
    }
    per_tech = ix_loto.field.per_technique(probe_alert) if ix_loto.field else {}
    assert target not in per_tech

    # T1059 record in ix_loto must match pure base clean_record MITRE text, NOT generated K_ALL text
    rec_t = ix_loto.recs[ix_loto.pos[target]]
    assert rec_t.text == mitre_text_by_id[target]

    # Neighboring technique (e.g., T1078) must STILL differ from base MITRE text due to K_ALL text
    rec_other = ix_loto.recs[ix_loto.pos["T1078"]]
    assert rec_other.text != mitre_text_by_id["T1078"]

    # Config can score cleanly without error
    cfg_a = load_frozen_dahr_configs(REPO_ROOT)["track_a"]
    ranked = rank_dahr(ix_loto, "shell spawned in container", probe_alert, cfg_a)
    assert target in ranked.ids

    # Unknown technique raises clearly
    with pytest.raises(ValueError):
        build_loto_index_for_technique(k_all_dks, "T9999")


def test_frozen_dahr_configs_match_tuned_files() -> None:
    cfgs = load_frozen_dahr_configs(REPO_ROOT)
    assert isinstance(cfgs["track_a"], DAHRConfig)
    assert cfgs["track_a"].use_field is True
    assert cfgs["track_a"].w_f == pytest.approx(0.55)
    assert isinstance(cfgs["track_b"], DAHRConfig)
    assert cfgs["track_b"].use_field is False
    assert cfgs["track_b"].w_f == pytest.approx(0.0)


def test_exact_mcnemar_and_holm_correction() -> None:
    mc = exact_mcnemar([1, 1, 1, 1, 0], [0, 0, 0, 1, 0])
    assert mc["n_a_only"] == 3
    assert mc["n_b_only"] == 0
    assert mc["p_mcnemar_exact"] == pytest.approx(0.25)

    adj = holm_bonferroni([0.01, 0.04, 0.20])
    assert adj == pytest.approx([0.03, 0.08, 0.20])


def test_predictions_1_and_2_decision_logic_and_minilm_check() -> None:
    minilm = check_minilm_onnx_available(REPO_ROOT)
    assert minilm["available"] is False

    fake_p3 = {
        "metadata": {"minilm_status": minilm},
        "summary_rows": [
            *[
                {
                    "row_set": "PRIMARY",
                    "filter": "all_rows",
                    "track": "B",
                    "kb": "mitre",
                    "form": "indep",
                    "method": "dahr",
                    "env": env,
                    "n": 100,
                    "P@1": 0.02,
                    "P@1_ci95": [0.0, 0.05],
                }
                for env in ("E1", "E2", "E3", "POOLED")
            ],
            *[
                {
                    "row_set": "PRIMARY",
                    "filter": "all_rows",
                    "track": "A",
                    "kb": "K_ALL",
                    "form": "raw",
                    "method": "dahr",
                    "env": env,
                    "n": 100,
                    "P@1": 0.95,
                    "P@1_ci95": [0.91, 0.99],
                }
                for env in ("E1", "E2", "E3", "POOLED")
            ],
        ],
        "per_scenario_rows": [
            {
                "row_set": "PRIMARY",
                "track": "A",
                "kb": "K_ALL",
                "form": "raw",
                "method": "dahr",
                "scenario": "S1",
                "pooled_p1": 1.0,
                "pooled_n": 18,
            }
        ],
    }
    fake_p4 = {
        "summary_rows": [
            {
                "scope": "POOLED",
                "method": "dahr",
                "P@1": 0.14,
                "P@1_ci95": [0.05, 0.25],
                "n": 834,
            }
        ]
    }
    preds = evaluate_predictions_1_and_2(fake_p3, fake_p4)
    assert preds["prediction_1"]["verdict"] == "held"
    assert preds["prediction_2"]["verdict"] == "first_clause_held_second_untestable_directly"
    assert preds["prediction_2"]["second_clause_testable_directly"] is False


def test_rank_from_tram_subseq_probs_matches_max_over_subsequences() -> None:
    from sentinelmesh_x.baselines.tram import CLASSES, create_subsequences

    query = "w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12 w13 w14 w15 w16 w17 w18 w19"
    subs = create_subsequences(query, n=13, stride=5)
    assert len(subs) == 4
    sub_probs = {s: np.zeros(len(CLASSES), dtype=np.float32) for s in subs}
    # Peak for T1190 on subsequence 2 and T1078 on subsequence 0 (slightly lower)
    idx_1190 = CLASSES.index("T1190")
    idx_1078 = CLASSES.index("T1078")
    sub_probs[subs[0]][idx_1078] = 0.80
    sub_probs[subs[2]][idx_1190] = 0.92
    ranked = rank_from_tram_subseq_probs(query, sub_probs)
    assert ranked[0] == "T1190"
    assert ranked[1] == "T1078"
