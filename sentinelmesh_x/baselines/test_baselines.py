"""Unit tests for sentinelmesh_x.baselines (matching, coverage, and model baselines)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinelmesh_x.baselines.match import (
    match_rank,
    matches_technique,
    parent_technique,
    study_techniques,
    technique_coverage,
)
from sentinelmesh_x.baselines.tram import CLASSES, TRAM_REPO_COMMIT

REPO_ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = REPO_ROOT / "models"
MANIFEST_PATH = REPO_ROOT / "sentinelmesh_x" / "baselines" / "MODELS.json"


def test_parent_technique_and_matches_technique():
    assert parent_technique("T1003.008") == "T1003"
    assert parent_technique("T1041") == "T1041"

    assert matches_technique("T1041", "T1041", level="exact")
    assert not matches_technique("T1003.001", "T1003.008", level="exact")
    assert matches_technique("T1003.001", "T1003.008", level="parent")
    assert matches_technique("T1021.001", "T1021", level="parent")
    assert not matches_technique("T1078", "T1070", level="parent")
    assert not matches_technique("", "T1078", level="exact")

    with pytest.raises(ValueError):
        matches_technique("T1041", "T1041", level="invalid")


def test_match_rank():
    ranked = ["T1078", "T1003.001", "T1041", "T1021.001"]
    assert match_rank(ranked, "T1041", level="exact") == 3
    assert match_rank(ranked, "T1003.008", level="exact") == 5
    assert match_rank(ranked, "T1003.008", level="parent") == 2
    assert match_rank(ranked, "T1021", level="parent") == 4
    assert match_rank(ranked, "T1212", level="parent") == 5


def test_tram_classes_and_study_coverage():
    assert len(CLASSES) == 50
    assert len(set(CLASSES)) == 50
    assert len(TRAM_REPO_COMMIT) == 40

    study = study_techniques()
    assert len(study) == 25

    cov = technique_coverage(study, CLASSES)
    assert cov["target_count"] == 25
    assert cov["candidate_count"] == 50
    assert cov["exact_count"] == 7
    assert set(cov["exact_covered"]) == {
        "T1041",
        "T1078",
        "T1110",
        "T1190",
        "T1552.001",
        "T1083",
        "T1564.001",
    }
    assert cov["parent_count"] == 16
    assert cov["not_covered_count"] == 9
    assert set(cov["not_covered"]) == {
        "T1212",
        "T1620",
        "T1485",
        "T1546.004",
        "T1098",
        "T1020",
        "T1098.004",
        "T1132",
        "T1611",
    }


def test_attack_bert_retriever_if_models_present():
    ab_dir = MODELS_DIR / "attack-bert"
    if not ab_dir.exists():
        pytest.skip("models/attack-bert/ not downloaded; run tools/fetch_baseline_models.py")

    from sentinelmesh_x.baselines.attack_bert import AttackBertRetriever

    corpus_texts = [
        "Execute SQL injection against web application login form to dump database records.",
        "Attempt SSH brute force password guessing against remote authentication daemon.",
        "Delete bash history files and clear audit logs to hide attacker tracks.",
    ]
    corpus_ids = ["T1190", "T1110", "T1070"]
    retriever = AttackBertRetriever(corpus_texts, corpus_ids, model_path=ab_dir, device="cpu")
    assert retriever.max_seq_length >= 128

    ranked = retriever.rank("attacker sends SQLi payload to webapp authentication endpoint")
    assert set(ranked) == set(corpus_ids)
    assert ranked[0] == "T1190"

    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        fc = manifest["functional_checks"]["attack_bert"]
        cos = retriever.cosine(fc["sentence_a"], fc["sentence_b"])
        assert abs(cos - fc["cosine"]) < 1e-4


def test_tram_classifier_if_models_present():
    tram_dir = MODELS_DIR / "tram-multi-label"
    tok_dir = MODELS_DIR / "scibert-tokenizer"
    if not (tram_dir.exists() and tok_dir.exists()):
        pytest.skip("models/tram-multi-label/ or scibert-tokenizer/ not downloaded")

    from sentinelmesh_x.baselines.tram import TramClassifier

    clf = TramClassifier(model_dir=tram_dir, tokenizer_dir=tok_dir, max_length=512)
    ranked = clf.rank(
        "It calls OpenProcess on lsass.exe with access flag set to VM_READ to read credentials."
    )
    assert len(ranked) == 50
    scores = [score for _tech, score in ranked]
    assert all(0.0 <= s <= 1.0 for s in scores)
    assert scores == sorted(scores, reverse=True)

    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        examples = manifest["functional_checks"]["tram"]["examples"]
        hits = 0
        for ex in examples:
            top1 = clf.rank(ex["sentence"])[0][0]
            if top1 in ex["labels"]:
                hits += 1
        assert hits >= 2
