"""Unit tests for analysis_env2 loader, checksum verification, statistics, P1, and P2."""

from __future__ import annotations

import hashlib
import json
import math
import shutil
from pathlib import Path
from typing import Any, Dict, List

import pytest

from analysis_env2.dataset import (
    RAW_CAPTURE_FILES,
    ChecksumVerificationError,
    LoadedDataset,
    LoadedRun,
    load_dataset,
    verify_raw_checksums,
)
from analysis_env2.p1_detection import compute_p1, scenario_fired_in_run
from analysis_env2.p2_false_alarms import compute_p2, is_host_alert
from analysis_env2.stats_utils import (
    clopper_pearson_ci,
    exact_fisher_rx2,
    holm_bonferroni,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_runs_json_inventory_and_excluded() -> None:
    runs_cfg = json.loads((REPO_ROOT / "analysis_env2" / "RUNS.json").read_text(encoding="utf-8"))
    committed = runs_cfg["committed_runs"]
    assert len(committed) == 24

    for env in ("E1", "E2", "E3"):
        eruns = [r for r in committed if r["env"] == env]
        assert len(eruns) == 8
        assert sum(1 for r in eruns if r["type"] == "attack") == 6
        assert sum(1 for r in eruns if r["type"] == "benign-only") == 2
        expected_commit = {"E1": "2b50188", "E2": "8336af9", "E3": "4bb1359"}[env]
        assert all(r["capture_commit"] == expected_commit for r in eruns)

    excluded_ids = {r["run_id"] for r in runs_cfg["excluded_runs"]}
    for smoke_id in (
        "20261116T042649Z",
        "20261116T044115Z",
        "20261116T060830Z",
        "20261116T062058Z",
        "20261121T140409Z",
        "20261127T193535Z",
        "20261127T202338Z",
    ):
        assert smoke_id in excluded_ids
    for e2_first in (
        "20261129T162428Z",
        "20261129T163515Z",
        "20261129T164609Z",
        "20261129T165646Z",
        "20261129T170726Z",
    ):
        assert e2_first in excluded_ids
    for e3_first in (
        "20261130T175127Z",
        "20261130T180623Z",
        "20261130T182317Z",
        "20261130T183805Z",
    ):
        assert e3_first in excluded_ids


def test_real_dataset_checksum_verification() -> None:
    ds = load_dataset(repo_root=REPO_ROOT, verify_checksums=True)
    # 18 attack runs * 5 raw files + 6 benign-only runs * 4 raw files = 114
    assert ds.checksum_verified_count == 114
    assert len(ds.runs) == 24


def test_verify_checksums_skips_derived_but_fails_on_tampered_raw(tmp_path: Path) -> None:
    run_id = "20261199T000000Z"
    run_dir = tmp_path / "eval" / "runs" / run_id
    run_dir.mkdir(parents=True)

    raw_contents = {
        "alerts.jsonl": b"{}\n",
        "falco_alerts_raw.jsonl": b"{}\n",
        "scenario_windows.json": b'{"S1":{"start":"2026-11-30T00:00:00Z","end":"2026-11-30T00:00:10Z"}}\n',
        "benign_actions.jsonl": b"",
        "run_manifest.txt": b"git_commit: deadbeef\nkernel: 6.0.0\n",
    }
    derived_contents = {
        "alerts_attributed.jsonl": b'{"changed_in_a3c":true}\n',
        "baseline1_results.json": b'{"changed":true}\n',
        "run_report.txt": b"updated report\n",
    }

    sums_lines: List[str] = []
    for name, content in raw_contents.items():
        (run_dir / name).write_bytes(content)
        sums_lines.append(f"{_sha256_bytes(content)}  eval/runs/{run_id}/{name}")
    # Deliberately record a different hash for derived files as existed pre-A3c.
    for name, content in derived_contents.items():
        (run_dir / name).write_bytes(content)
        sums_lines.append(f"{'0' * 64}  eval/runs/{run_id}/{name}")

    checksum_rel = "eval/runs/TEST_SHA256SUMS.txt"
    (tmp_path / checksum_rel).write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    spec = [{"run_id": run_id, "type": "attack", "checksum_manifest": checksum_rel}]
    assert verify_raw_checksums(spec, repo_root=tmp_path) == len(RAW_CAPTURE_FILES)

    # Now tamper with raw alerts.jsonl -> verification must stop with ChecksumVerificationError.
    (run_dir / "alerts.jsonl").write_bytes(b'{"tampered":1}\n')
    with pytest.raises(ChecksumVerificationError, match="alerts.jsonl"):
        verify_raw_checksums(spec, repo_root=tmp_path)


def test_stats_utils_exact_values() -> None:
    lo6, hi6 = clopper_pearson_ci(6, 6)
    assert math.isclose(lo6, 0.025 ** (1.0 / 6.0), rel_tol=1e-9)
    assert hi6 == 1.0

    lo0, hi0 = clopper_pearson_ci(0, 6)
    assert lo0 == 0.0
    assert math.isclose(hi0, 1.0 - 0.025 ** (1.0 / 6.0), rel_tol=1e-9)

    # Exact Freeman-Halton for [[6,0],[6,0],[0,6]] is 3 symmetric extreme tables out of C(18, 6).
    p_3x2 = exact_fisher_rx2([(6, 0), (6, 0), (0, 6)])
    assert math.isclose(p_3x2, 3.0 / math.comb(18, 6), rel_tol=1e-12)
    assert exact_fisher_rx2([(6, 0), (6, 0), (6, 0)]) == 1.0

    adj = holm_bonferroni([0.04, 0.01, 0.02])
    assert math.isclose(adj[1], 0.03, rel_tol=1e-12)
    assert math.isclose(adj[2], 0.04, rel_tol=1e-12)
    assert math.isclose(adj[0], 0.04, rel_tol=1e-12)


def _synthetic_run(
    run_id: str,
    env: str,
    subnet: str,
    alerts: List[Dict[str, Any]],
    windows: Dict[str, Dict[str, str]],
    run_type: str = "attack",
    benign_minutes: float = 15.0,
) -> LoadedRun:
    return LoadedRun(
        run_id=run_id,
        env=env,
        run_type=run_type,
        subnet=subnet,
        capture_commit="abc1234",
        git_commit="abc1234",
        kernel="6.0.0",
        checksum_manifest="unused",
        run_dir=Path("."),
        alerts=alerts,
        scenario_windows=windows,
        benign_actions=[],
        baseline1_results={"benign_minutes": benign_minutes, "results": {}},
        manifest_text="",
    )


def test_p1_firing_rule_boundaries_and_attributes() -> None:
    win = {"S1": {"start": "2026-11-30T10:00:00Z", "end": "2026-11-30T10:00:10Z"}}

    # 1. Collateral + non-designated + out-of-window designated must NOT count as firing.
    run_no = _synthetic_run(
        "r_no",
        "E1",
        "10.0.0.0/16",
        alerts=[
            {
                "timestamp": "2026-11-30T09:59:59Z",
                "attribution": "attack",
                "designated_rule": True,
                "title": "S1",
            },
            {
                "timestamp": "2026-11-30T10:00:11Z",
                "attribution": "attack",
                "designated_rule": True,
                "title": "S1",
            },
            {
                "timestamp": "2026-11-30T10:00:05Z",
                "attribution": "attack_collateral",
                "designated_rule": True,
                "title": "S1",
            },
            {
                "timestamp": "2026-11-30T10:00:05Z",
                "attribution": "attack",
                "designated_rule": False,
                "title": "Other rule",
            },
        ],
        windows=win,
    )
    res_no = scenario_fired_in_run(run_no, "S1")
    assert res_no["fired"] is False
    assert res_no["matched_alert_count"] == 0

    # 2. Alert right at inclusive end boundary with attack & designated_rule is True -> fires.
    run_yes = _synthetic_run(
        "r_yes",
        "E1",
        "10.0.0.0/16",
        alerts=[
            {
                "timestamp": "2026-11-30T10:00:10Z",
                "attribution": "attack",
                "designated_rule": True,
                "title": "S1",
            }
        ],
        windows=win,
    )
    res_yes = scenario_fired_in_run(run_yes, "S1")
    assert res_yes["fired"] is True
    assert res_yes["matched_alert_count"] == 1


def test_p2_counts_all_alerts_and_splits_host_container_infra() -> None:
    gt = {"scenarios": {"S1": {"name": "S1", "tactic": "IA", "technique_id": "T1190", "target_container": "webapp", "detection": {"source": "log-tail"}, "expected_alert": True}}}
    b_runs = []
    for env in ("E1", "E2", "E3"):
        alerts = [
            {
                "title": "Launch Package Management Process in Container",
                "attribution": "benign",
                "service": "database",
                "event": {"container.name": "db"},
            },
            {
                "title": "Unexpected UDP Traffic",
                "attribution": "benign",
                "service": "host",
                "event": {"container.name": "host"},
            },
            {
                "title": "Change thread namespace",
                "attribution": "infrastructure",
                "infrastructure_clause": "runtime_process",
                "service": "host",
                "event": {"container.name": "host"},
            },
        ]
        b_run = _synthetic_run(
            f"b_{env}",
            env,
            "172.30.0.0/16",
            alerts=alerts,
            windows={},
            run_type="benign-only",
            benign_minutes=30.0,
        )
        # 500 real benign actions + 2 pause/resume control markers (must be excluded -> 500).
        b_run = LoadedRun(
            **{
                **b_run.__dict__,
                "benign_actions": (
                    [{"action": "correct_login"}] * 500
                    + [{"action": "pause"}, {"action": "resume"}]
                ),
            }
        )
        b_runs.append(b_run)
    ds = LoadedDataset(runs=b_runs, excluded_runs=[], ground_truth=gt, checksum_verified_count=0)
    p2 = compute_p2(ds)
    tot_e1 = p2["by_env"]["E1"]["total"]
    assert tot_e1["hours"] == 0.5
    assert tot_e1["benign_actions"] == 500
    assert tot_e1["total"] == 3
    assert tot_e1["rate_per_hour"] == 6.0
    assert tot_e1["rate_per_1k_actions"] == 6.0
    assert tot_e1["rate_per_hour_capture_range"] == [6.0, 6.0]
    assert tot_e1["rate_per_1k_actions_capture_range"] == [6.0, 6.0]
    assert "within-capture Poisson interval" in tot_e1["within_capture_poisson_ci95_label"]
    assert len(tot_e1["within_capture_poisson_ci95"]) == 2
    assert tot_e1["container"] == 1
    assert tot_e1["host"] == 2
    assert tot_e1["infrastructure_total"] == 1
    assert tot_e1["infrastructure_host"] == 1
    assert tot_e1["non_infrastructure_total"] == 2
    assert is_host_alert({"service": "host", "event": {}}) is True
    assert is_host_alert({"service": "webapp", "event": {"container.name": "smx-webapp"}}) is False


def test_p2_capture_ranges_and_per_1k_actions_across_two_captures() -> None:
    gt = {"scenarios": {}}
    runs: List[LoadedRun] = []
    # E1 has 2 captures with different volumes: 4 alerts/1h/400 actions and 6 alerts/1h/600 actions.
    configs = [
        ("E1", "c1", 4, 400),
        ("E1", "c2", 6, 600),
        ("E2", "c3", 2, 500),
        ("E3", "c4", 2, 500),
    ]
    for env, rid, n_alerts, n_actions in configs:
        base = _synthetic_run(
            rid,
            env,
            "172.30.0.0/16",
            alerts=[
                {
                    "title": "Unexpected UDP Traffic",
                    "attribution": "benign",
                    "service": "host",
                    "event": {"container.name": "host"},
                }
            ]
            * n_alerts,
            windows={},
            run_type="benign-only",
            benign_minutes=60.0,
        )
        runs.append(
            LoadedRun(
                **{
                    **base.__dict__,
                    "benign_actions": (
                        [{"action": "correct_login"}] * n_actions
                        + [{"action": "pause"}, {"action": "resume"}] * 3
                    ),
                }
            )
        )
    ds = LoadedDataset(runs=runs, excluded_runs=[], ground_truth=gt, checksum_verified_count=0)
    p2 = compute_p2(ds)
    e1 = p2["by_env"]["E1"]["total"]
    assert e1["hours"] == 2.0
    assert e1["benign_actions"] == 1000
    assert e1["total"] == 10
    assert e1["rate_per_hour"] == 5.0
    assert e1["capture_rates_per_hour"] == [4.0, 6.0]
    assert e1["rate_per_hour_capture_range"] == [4.0, 6.0]
    assert e1["rate_per_1k_actions"] == 10.0
    assert e1["capture_rates_per_1k_actions"] == [10.0, 10.0]
    assert e1["rate_per_1k_actions_capture_range"] == [10.0, 10.0]
