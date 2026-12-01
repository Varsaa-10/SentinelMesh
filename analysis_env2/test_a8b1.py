"""Unit tests for A8b-1 P3/P4 inputs, knowledge sets, KB builder, and secondary rule parsing."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelmesh_x.experiments.common import build_raw_condition, make_index, targets  # noqa: E402
from sentinelmesh_x.knowledge_gen import generate_all  # noqa: E402
from sentinelmesh_x.track_b import (  # noqa: E402
    assert_alert_clean,
    assert_query_clean,
    build_independent_query,
    independent_alert,
)

from analysis_env2.dataset import load_dataset  # noqa: E402
from analysis_env2.kb_builder import (  # noqa: E402
    build_knowledge_sets,
    build_raw_from_knowledge,
    make_index_from_knowledge,
)
from analysis_env2.p3_rows import (  # noqa: E402
    build_all_deployed_forbidden_phrases,
    build_p3_rows,
    resolve_truth_technique,
)
from analysis_env2.secondary_rules import parse_manifest_rule_hashes, subnet_to_prefix  # noqa: E402


def test_knowledge_sets_k_all_and_k_designated() -> None:
    ks = build_knowledge_sets(REPO_ROOT)
    s_all = ks["summary_k_all"]
    s_des = ks["summary_k_designated"]

    assert s_all["num_rules"] == 105
    assert s_all["unknown_leaves_count"] == 0
    assert s_all["study25_covered_count"] == 25
    assert s_all["study25_missing"] == []

    assert s_des["num_rules"] == 28
    assert s_des["unknown_leaves_count"] == 0
    assert s_des["study25_covered_count"] == 25
    assert s_des["study25_missing"] == []


def test_kb_builder_reproduces_common_auto() -> None:
    dks = generate_all(REPO_ROOT)
    expected = build_raw_condition("corpus_full", "auto")
    rebuilt = build_raw_from_knowledge(
        dks, corpus="corpus_full", attach_to_techniques=targets(), lexicon=False
    )
    assert rebuilt == expected

    ix_expected = make_index("corpus_full", "auto")
    ix_rebuilt = make_index_from_knowledge(
        dks, corpus="corpus_full", attach_to_techniques=targets(), lexicon=False
    )
    assert ix_rebuilt.ids == ix_expected.ids
    assert [r.text for r in ix_rebuilt.recs] == [r.text for r in ix_expected.recs]


def test_resolve_truth_technique_for_s10_and_single() -> None:
    gt = json.loads((REPO_ROOT / "eval" / "ground_truth.json").read_text(encoding="utf-8"))["scenarios"]
    s10_alert = {
        "component_scenario": "S9",
        "rule_technique": "T1003.008",
        "ground_truth_technique": "N/A — composite of T1190, T1078, T1212, T1003.008, T1041",
    }
    tech, src = resolve_truth_technique(s10_alert, "S10", gt)
    assert tech == "T1003.008"
    assert src == "S10_recorded_stage_rule_technique"

    s1_alert = {"ground_truth_technique": "T1190", "rule_technique": "T1190"}
    tech1, src1 = resolve_truth_technique(s1_alert, "S1", gt)
    assert tech1 == "T1190"
    assert src1 == "ground_truth_technique"


def test_track_b_leakage_flagging_keeps_and_flags_dirty_row() -> None:
    gt = json.loads((REPO_ROOT / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    phrases = build_all_deployed_forbidden_phrases(gt)
    dirty_alert = {
        "source": "falco",
        "title": "Terminal shell in container",
        "event": {"proc.cmdline": "Terminal shell in container for T1059 S11"},
    }
    ia = independent_alert(dirty_alert)
    iq = build_independent_query(dirty_alert)
    assert_alert_clean(ia)
    with pytest.raises(Exception):
        assert_query_clean(iq, phrases)


def test_p3_rows_real_dataset_counts_and_cleanliness() -> None:
    ds = load_dataset(repo_root=REPO_ROOT, verify_checksums=True)
    bundle = build_p3_rows(ds, inject_stock_templates=True)
    assert bundle["shape_audit"]["shape_failure_count"] == 0
    assert bundle["query_audit"]["track_a_error_count"] == 0
    assert bundle["leakage_audit"]["failure_count"] == 0
    assert len(bundle["primary"]) == 834
    assert len(bundle["secondary"]) == 1431


def test_secondary_rule_helpers() -> None:
    assert subnet_to_prefix("172.30.0.0/16") == "172.30"
    assert subnet_to_prefix("10.50.0.0/16") == "10.50"
    sample = "abcd" * 16 + "  detection/falco-rules/s08_exfiltration.yaml\nother line\n"
    parsed = parse_manifest_rule_hashes(sample)
    assert parsed == {"detection/falco-rules/s08_exfiltration.yaml": "abcd" * 16}
