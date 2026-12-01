"""Unit tests for eval/harness.py ENV2 additions."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from eval import harness
from linux_run.lab_env import parse_env_file, read_prefix_from_manifest


def test_build_falco_command_with_stock_rules_order(tmp_path):
    rules_dir = tmp_path / "falco-rules"
    stock_dir = tmp_path / "falco-stock"
    rules_dir.mkdir()
    stock_dir.mkdir()

    s05 = rules_dir / "s05_db_access.yaml"
    s05.write_text("- rule: r1\n", encoding="utf-8")
    for fname in harness.STOCK_FALCO_FILES:
        (stock_dir / fname).write_text(f"# {fname}\n", encoding="utf-8")

    cmd_base = harness.build_falco_command(rules_dir, include_stock_falco=False)
    assert cmd_base == ["stdbuf", "-oL", "falco", "-o", "json_output=true", "-r", str(s05)]

    cmd_stock = harness.build_falco_command(rules_dir, include_stock_falco=True)
    r_args = [cmd_stock[i + 1] for i, tok in enumerate(cmd_stock) if tok == "-r"]
    assert r_args == [
        str(s05),
        str(stock_dir / "falco_rules.yaml"),
        str(stock_dir / "falco-incubating_rules.yaml"),
        str(stock_dir / "falco-sandbox_rules.yaml"),
    ]


def test_attack_order_includes_s11_to_s28_and_gates_s29():
    order_default = [sid for sid, _, _, _ in harness.build_attack_order()]
    assert [f"S{i}" for i in range(11, 29)] == [s for s in order_default if int(s[1:]) >= 11]
    assert "S29" not in order_default

    order_priv = harness.build_attack_order(privileged_debug=True, chain_script="scenario10_chain.sh")
    sids_priv = [sid for sid, _, _, _ in order_priv]
    assert "S29" in sids_priv
    assert sids_priv[-1] == "S10"
    s29_entry = next(item for item in order_priv if item[0] == "S29")
    assert s29_entry[3] == ["--privileged-debug"]


def test_run_attack_scripts_records_every_scenario_window(tmp_path, monkeypatch):
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    for _, fname, _ in harness.DEFAULT_ATTACK_ORDER[:2]:
        (scripts_dir / fname).write_text("exit 0\n", encoding="utf-8")

    calls = []

    def fake_run(cmd, timeout=30, capture_output=True, text=True):
        calls.append(cmd)
        return type("Res", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(harness, "SECONDS_BETWEEN_ATTACKS", 0)
    monkeypatch.setattr(harness.time, "sleep", lambda _s: None)
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    windows, chain_win = harness.run_attack_scripts(scripts_dir)
    assert set(windows.keys()) == {"S1", "S2"}
    assert chain_win is None
    for sid in ("S1", "S2"):
        assert "start" in windows[sid] and "end" in windows[sid]
        assert windows[sid]["start"] <= windows[sid]["end"]
    assert len(calls) == 2


def test_score_against_ground_truth_stock_and_benign():
    gt = json.loads((Path(__file__).resolve().parents[1] / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    stock_alert = {
        "source": "falco",
        "scenario": "",
        "attributed_scenario": "S11",
        "severity": "WARNING",
        "title": "Terminal shell in container",
    }

    res_no_stock = harness.score_against_ground_truth([stock_alert], gt, include_stock_falco=False)
    assert "S11" not in res_no_stock
    assert "S29" not in res_no_stock

    res_stock = harness.score_against_ground_truth([stock_alert], gt, include_stock_falco=True)
    assert res_stock["S11"]["fired"] is True
    assert res_stock["S11"]["matches_expectation"] is True
    assert res_stock["S20"]["fired"] is False
    assert res_stock["S20"]["matches_expectation"] is True
    assert res_stock["S26"]["fired"] is False
    assert res_stock["S26"]["matches_expectation"] is True
    assert "S29" not in res_stock

    res_priv = harness.score_against_ground_truth([stock_alert], gt, include_stock_falco=True, privileged_debug=True)
    assert "S29" in res_priv

    assert harness.score_against_ground_truth([stock_alert], gt, benign_only=True) == {}


def test_start_benign_workload_passes_out_env(tmp_path, monkeypatch):
    captured = {}

    def fake_popen(cmd, stdout=None, stderr=None, env=None):
        captured["cmd"] = cmd
        captured["env"] = env
        return type("Proc", (), {"poll": lambda self: 0})()

    monkeypatch.setattr(harness.subprocess, "Popen", fake_popen)
    out_dir = tmp_path / "run_001"
    out_dir.mkdir()
    _proc, log_f = harness.start_benign_workload(
        tmp_path / "benign_workload.sh",
        5,
        out_dir / "benign.log",
        out_dir=out_dir,
    )
    log_f.close()
    assert captured["env"]["OUT"] == str(out_dir)


def test_load_benign_actions_and_dual_reports(tmp_path):
    gt = json.loads((Path(__file__).resolve().parents[1] / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    actions_file = tmp_path / "benign_actions.jsonl"
    actions_file.write_text(
        json.dumps(
            {
                "start": "2026-11-15T12:00:02Z",
                "end": "2026-11-15T12:00:02Z",
                "container": "sentinelmesh-webapp",
                "action": "log_rotation",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    loaded = harness.load_benign_actions(actions_file)
    assert len(loaded) == 1
    assert loaded[0]["action"] == "log_rotation"
    assert harness.load_benign_actions(tmp_path / "missing.jsonl") == []

    ambiguous_s11 = {
        "source": "falco",
        "scenario": "",
        "attributed_scenario": "S11",
        "attribution": "ambiguous",
        "severity": "WARNING",
        "title": "Terminal shell in container",
    }
    clear_s25 = {
        "source": "falco",
        "scenario": "",
        "attributed_scenario": "S25",
        "attribution": "attack",
        "severity": "WARNING",
        "title": "Launch Suspicious Network Tool in Container",
    }
    att_summary = harness.summarize_attribution([ambiguous_s11, clear_s25])
    reports = harness.build_dual_reports(
        [ambiguous_s11, clear_s25],
        gt,
        att_summary,
        include_stock_falco=True,
    )
    assert reports["ambiguous_excluded"]["results"]["S11"]["fired"] is False
    assert reports["ambiguous_excluded"]["results"]["S25"]["fired"] is True
    assert reports["ambiguous_as_attack"]["results"]["S11"]["fired"] is True
    assert reports["ambiguous_as_attack"]["results"]["S25"]["fired"] is True


def test_write_run_manifest_records_container_digests(tmp_path, monkeypatch):
    def fake_run(cmd, capture_output=True, text=True, timeout=15):
        if cmd[:2] == ["docker", "ps"]:
            return type("Res", (), {"returncode": 0, "stdout": "sentinelmesh-webapp\nsentinelmesh-debug\n"})()
        if cmd[:2] == ["docker", "inspect"]:
            name = cmd[-1]
            if name == "sentinelmesh-debug":
                return type("Res", (), {"returncode": 0, "stdout": "alpine:3.19@sha256:aaa\tsha256:111\n"})()
            return type("Res", (), {"returncode": 0, "stdout": "sentinelmesh-webapp\tsha256:222\n"})()
        if cmd[:3] == ["docker", "image", "inspect"]:
            ref = cmd[-1]
            if ref == "sha256:111":
                return type("Res", (), {"returncode": 0, "stdout": json.dumps(["alpine@sha256:aaa"])})()
            return type("Res", (), {"returncode": 0, "stdout": json.dumps([])})()
        return type("Res", (), {"returncode": 1, "stdout": ""})()

    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    manifest = harness.write_run_manifest(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    assert "sentinelmesh-debug image=alpine:3.19@sha256:aaa digest=alpine@sha256:aaa image_id=sha256:111" in text
    assert "sentinelmesh-webapp image=sentinelmesh-webapp digest=sha256:222 image_id=sha256:222" in text


def test_score_against_ground_truth_excludes_setup_alerts():
    gt = json.loads((Path(__file__).resolve().parents[1] / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    setup_s7 = {
        "source": "log-tail",
        "scenario": "S7",
        "attributed_scenario": "unattributed",
        "attribution": "setup",
        "severity": "WARNING",
        "title": gt["scenarios"]["S7"]["detection"]["expected_title"],
    }
    res = harness.score_against_ground_truth([setup_s7], gt, include_stock_falco=True)
    assert res["S7"]["fired"] is False
    assert res["S7"]["match_count"] == 0


def test_run_attack_scripts_lock_busy_wait_and_seconds_between_attacks(tmp_path, monkeypatch):
    assert harness.SECONDS_BETWEEN_ATTACKS == 15

    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    for _, fname, _ in harness.DEFAULT_ATTACK_ORDER[:2]:
        (scripts_dir / fname).write_text("exit 0\n", encoding="utf-8")

    run_dir = tmp_path / "run_001"
    run_dir.mkdir()
    lock_path = run_dir / "attack.lock"
    busy_path = Path(f"{lock_path}.busy")

    busy_path.write_text("", encoding="utf-8")
    sleeps = []
    saw_lock_during_run = []

    def fake_sleep(secs):
        sleeps.append(secs)
        # Clear busy file on the second busy poll tick before S1 runs
        if secs == 0.1 and busy_path.exists() and len(sleeps) >= 2:
            busy_path.unlink()

    def fake_run(cmd, timeout=30, capture_output=True, text=True):
        saw_lock_during_run.append((Path(cmd[1]).name, lock_path.exists(), busy_path.exists()))
        return type("Res", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(harness.time, "sleep", fake_sleep)
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    windows, _ = harness.run_attack_scripts(scripts_dir, lock_path=lock_path)
    assert not lock_path.exists()
    assert len(saw_lock_during_run) == 2
    assert all(locked and not busy for _, locked, busy in saw_lock_during_run)

    for sid in ("S1", "S2"):
        w = windows[sid]
        assert w["lock_start"] <= w["start"] <= w["end"] <= w["lock_end"]

    # Two busy-wait 0.1s ticks + two scenarios each with
    # (quiet_margin=3, post_wait=3, lock_tail=3, inter_gap=6)
    assert sleeps == [0.1, 0.1, 3, 3, 3, 6, 3, 3, 3, 6]


def test_run_attack_scripts_window_starts_3s_after_last_benign_action_end(tmp_path, monkeypatch):
    """F8: window start >= 3 s after the benign busy file clears; lock held >= 3 s after window end."""
    from datetime import datetime as real_datetime, timedelta, timezone

    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    for _, fname, _ in harness.DEFAULT_ATTACK_ORDER[:2]:
        (scripts_dir / fname).write_text("exit 0\n", encoding="utf-8")

    lock_path = tmp_path / "attack.lock"
    busy_path = Path(f"{lock_path}.busy")
    busy_path.write_text("", encoding="utf-8")

    base = real_datetime(2026, 11, 16, 6, 8, 30, tzinfo=timezone.utc)
    clock = {"t": 0.0}
    benign_end = {}

    class FakeDatetime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            return base + timedelta(seconds=clock["t"])

    def fake_sleep(secs):
        clock["t"] += secs
        # Benign action finishes (busy file removed) at a fractional second.
        if busy_path.exists() and clock["t"] >= 0.7:
            busy_path.unlink()
            benign_end["t"] = base + timedelta(seconds=clock["t"])

    def fake_run(cmd, timeout=30, capture_output=True, text=True):
        clock["t"] += 0.4
        return type("Res", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(harness, "datetime", FakeDatetime)
    monkeypatch.setattr(harness.time, "sleep", fake_sleep)
    monkeypatch.setattr(harness.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    windows, _ = harness.run_attack_scripts(scripts_dir, lock_path=lock_path)

    def parse(ts):
        return real_datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    # Benign end is recorded at whole seconds by benign_workload.sh (truncated).
    benign_end_whole = benign_end["t"].replace(microsecond=0)
    s1 = windows["S1"]
    assert (parse(s1["start"]) - benign_end_whole).total_seconds() >= 3
    for sid in ("S1", "S2"):
        w = windows[sid]
        assert (parse(w["lock_end"]) - parse(w["end"])).total_seconds() >= 3


def test_start_benign_workload_passes_attack_lock_env(tmp_path, monkeypatch):
    captured = {}

    def fake_popen(cmd, stdout=None, stderr=None, env=None):
        captured["env"] = env
        return type("Proc", (), {"poll": lambda self: 0})()

    monkeypatch.setattr(harness.subprocess, "Popen", fake_popen)
    out_dir = tmp_path / "run_002"
    out_dir.mkdir()
    lock_path = out_dir / "attack.lock"
    _proc, log_f = harness.start_benign_workload(
        tmp_path / "benign_workload.sh",
        5,
        out_dir / "benign.log",
        out_dir=out_dir,
        attack_lock_path=lock_path,
    )
    log_f.close()
    assert captured["env"]["OUT"] == str(out_dir)
    assert captured["env"]["SM_ATTACK_LOCK"] == str(lock_path)


def test_score_against_ground_truth_counts_designated_rule_and_excludes_collateral():
    gt = json.loads((Path(__file__).resolve().parents[1] / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    windows = {
        "S11": {"start": "2026-11-16T04:28:02Z", "end": "2026-11-16T04:28:06Z"},
        "S12": {"start": "2026-11-16T04:28:07Z", "end": "2026-11-16T04:28:16Z"},
        "S20": {"start": "2026-11-16T04:28:59Z", "end": "2026-11-16T04:29:04Z"},
    }
    raw_alerts = [
        # S9 lab rule firing during S20 on database -> designated_rule=False, must NOT count as S9 or S20 firing
        {
            "source": "falco",
            "scenario": "S9",
            "severity": "CRITICAL",
            "title": "SentinelMesh Sensitive Credential File Read",
            "timestamp": "2026-11-16T04:29:00Z",
            "service": "database",
            "event": {"container.name": "sentinelmesh-database", "fd.name": "/etc/shadow"},
        },
        # Non-designated stock rule during S12 -> must NOT count as S12 firing
        {
            "source": "falco",
            "scenario": "",
            "severity": "CRITICAL",
            "title": "Read ssh information",
            "timestamp": "2026-11-16T04:28:13Z",
            "service": "webapp",
            "falco_tags": ["T1005"],
            "event": {"container.name": "sentinelmesh-webapp"},
        },
        # Collateral Terminal shell in database during S11 -> must NOT count as S11 firing
        {
            "source": "falco",
            "scenario": "",
            "severity": "WARNING",
            "title": "Terminal shell in container",
            "timestamp": "2026-11-16T04:28:03Z",
            "service": "database",
            "falco_tags": ["T1059"],
            "event": {"container.name": "sentinelmesh-database"},
        },
    ]

    attributed = harness.attribute_alerts(raw_alerts, windows, gt)
    res = harness.score_against_ground_truth(attributed, gt, include_stock_falco=True)
    assert res["S9"]["fired"] is False
    assert res["S11"]["fired"] is False
    assert res["S12"]["fired"] is False
    assert res["S20"]["fired"] is False


def test_check_run_benign_only_skips_s10_and_reports_collateral(tmp_path, monkeypatch, capsys):
    import sys
    from linux_run import check_run

    # 1. Benign-only run: S10 chain skipped and exits cleanly (returns without sys.exit(2))
    benign_dir = tmp_path / "20261116T000000Z"
    benign_dir.mkdir()
    (benign_dir / "alerts.jsonl").write_text("", encoding="utf-8")
    (benign_dir / "alerts_attributed.jsonl").write_text("", encoding="utf-8")
    (benign_dir / "baseline1_results.json").write_text(
        json.dumps(
            {
                "benign_only": True,
                "single_scenario_pass_count": 0,
                "single_scenario_total": 0,
                "s10_chain_all_stages_fired": None,
                "attribution_summary": {
                    "by_attribution": {
                        "attack": 0,
                        "attack_collateral": 0,
                        "ambiguous": 0,
                        "benign": 0,
                        "setup": 0,
                        "unattributed": 0,
                    }
                },
                "results": {},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["check_run.py", str(benign_dir)])
    check_run.main()
    out_benign = capsys.readouterr().out
    assert "S10 chain: skipped (benign-only capture)" in out_benign
    assert "Attribution counts:" in out_benign

    # 2. Attack run with collateral alert prints collateral block
    atk_dir = tmp_path / "20261116T000100Z"
    atk_dir.mkdir()
    collateral_alert = {
        "source": "falco",
        "scenario": "",
        "severity": "WARNING",
        "title": "Launch Sensitive Mount Container",
        "timestamp": "2026-11-16T04:27:33Z",
        "service": "pensive_knuth",
        "attribution": "attack_collateral",
        "attributed_scenario": "S5",
        "rule_technique": "T1610",
        "event": {"container.name": "pensive_knuth"},
    }
    (atk_dir / "alerts.jsonl").write_text(json.dumps(collateral_alert) + "\n", encoding="utf-8")
    (atk_dir / "alerts_attributed.jsonl").write_text(json.dumps(collateral_alert) + "\n", encoding="utf-8")
    (atk_dir / "baseline1_results.json").write_text(
        json.dumps(
            {
                "benign_only": False,
                "single_scenario_pass_count": 0,
                "single_scenario_total": 0,
                "s10_chain_all_stages_fired": False,
                "attribution_summary": {
                    "by_attribution": {
                        "attack": 0,
                        "attack_collateral": 1,
                        "ambiguous": 0,
                        "benign": 0,
                        "setup": 0,
                        "unattributed": 0,
                    }
                },
                "results": {},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["check_run.py", str(atk_dir)])
    try:
        check_run.main()
    except SystemExit:
        pass
    out_atk = capsys.readouterr().out
    assert "Collateral alerts (1):" in out_atk
    assert "[S5] pensive_knuth / Launch Sensitive Mount Container (rule_technique=T1610)" in out_atk


def test_check_run_s5_lab_service_warning_skips_attack_collateral(tmp_path, monkeypatch, capsys):
    """F10: S5 source-IP block and lab-service warning ignore collateral of other scenarios."""
    import sys
    from linux_run import check_run

    run_dir = tmp_path / "20261116T060830Z"
    run_dir.mkdir()
    s5_collateral = {
        "source": "falco",
        "scenario": "S5",
        "severity": "WARNING",
        "title": "SentinelMesh Unauthorized Database Connection",
        "timestamp": "2026-11-16T06:10:00Z",
        "service": "database",
        "event": {"container.name": "sentinelmesh-database", "fd.rip": "172.30.0.6"},
        "attribution": "attack_collateral",
        "attributed_scenario": "S7",
    }
    s5_attack = dict(
        s5_collateral,
        event={"container.name": "sentinelmesh-database", "fd.rip": "172.30.0.7"},
        attribution="attack",
        attributed_scenario="S5",
    )
    lines = "\n".join(json.dumps(a) for a in (s5_collateral, s5_attack)) + "\n"
    (run_dir / "alerts.jsonl").write_text(lines, encoding="utf-8")
    (run_dir / "alerts_attributed.jsonl").write_text(lines, encoding="utf-8")
    (run_dir / "baseline1_results.json").write_text(
        json.dumps(
            {
                "benign_only": False,
                "single_scenario_pass_count": 1,
                "single_scenario_total": 1,
                "s10_chain_all_stages_fired": None,
                "attribution_summary": {},
                "results": {"S5": {"fired": True, "match_count": 1}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["check_run.py", str(run_dir)])
    try:
        check_run.main()
    except SystemExit:
        pass
    out = capsys.readouterr().out
    s5_block = out.split("S5 alerts by source IP:", 1)[1].split("S6 writes:", 1)[0]
    assert "172.30.0.7" in s5_block
    assert "172.30.0.6" not in s5_block
    assert "S5 fired for lab service" not in out


def test_check_run_matched_column_uses_designated_rule_and_attack(tmp_path, monkeypatch, capsys):
    """F11: matched column counts designated_rule=True alerts with attribution in attack."""
    import sys
    from linux_run import check_run

    run_dir = tmp_path / "20261119T104620Z"
    run_dir.mkdir()
    s7_login = {
        "source": "log-tail",
        "scenario": "S7",
        "severity": "WARNING",
        "title": "Grafana Login Succeeded (unconfirmed)",
        "timestamp": "2026-11-19T10:47:00Z",
        "service": "dashboard",
        "attribution": "attack",
        "attributed_scenario": "S7",
        "designated_rule": True,
    }
    s7_anon = {
        "source": "log-tail",
        "scenario": "S7",
        "severity": "WARNING",
        "title": "Grafana Anonymous Dashboard Access",
        "timestamp": "2026-11-19T10:47:01Z",
        "service": "dashboard",
        "attribution": "attack",
        "attributed_scenario": "S7",
        "designated_rule": True,
    }
    s7_non_designated = {
        "source": "falco",
        "scenario": "",
        "severity": "WARNING",
        "title": "Terminal shell in container",
        "timestamp": "2026-11-19T10:47:01Z",
        "service": "dashboard",
        "attribution": "attack",
        "attributed_scenario": "S7",
        "designated_rule": False,
    }
    s7_collateral = {
        "source": "falco",
        "scenario": "",
        "severity": "WARNING",
        "title": "Grafana Login Succeeded",
        "timestamp": "2026-11-19T10:47:01Z",
        "service": "webapp",
        "attribution": "attack_collateral",
        "attributed_scenario": "S7",
        "designated_rule": True,
    }
    raw_lines = "\n".join(json.dumps(a) for a in (s7_login, s7_anon)) + "\n"
    att_lines = "\n".join(
        json.dumps(a) for a in (s7_login, s7_anon, s7_non_designated, s7_collateral)
    ) + "\n"
    (run_dir / "alerts.jsonl").write_text(raw_lines, encoding="utf-8")
    (run_dir / "alerts_attributed.jsonl").write_text(att_lines, encoding="utf-8")
    (run_dir / "baseline1_results.json").write_text(
        json.dumps(
            {
                "benign_only": False,
                "single_scenario_pass_count": 1,
                "single_scenario_total": 1,
                "s10_chain_all_stages_fired": None,
                "attribution_summary": {},
                "results": {"S7": {"fired": True, "match_count": 1}},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sys, "argv", ["check_run.py", str(run_dir)])
    try:
        check_run.main()
    except SystemExit:
        pass
    out = capsys.readouterr().out
    s7_line = next(line for line in out.splitlines() if line.strip().startswith("S7 "))
    assert "matched=2" in s7_line


def test_reattribute_rebuilds_outputs_writes_prev_and_keeps_raw(tmp_path, capsys):
    """F13: eval/reattribute.py backs up old derived files to *.prev without altering raw files."""
    from eval import reattribute

    run_dir = tmp_path / "20261119T104620Z"
    run_dir.mkdir()
    raw_falco = '{"rule":"Launch Sensitive Mount Container"}\n'
    (run_dir / "falco_alerts_raw.jsonl").write_text(raw_falco, encoding="utf-8")

    windows = {
        "S5": {"start": "2026-11-19T10:46:40Z", "end": "2026-11-19T10:46:48Z"},
        "S7": {"start": "2026-11-19T10:47:00Z", "end": "2026-11-19T10:47:05Z"},
    }
    (run_dir / "scenario_windows.json").write_text(json.dumps(windows), encoding="utf-8")
    (run_dir / "benign_actions.jsonl").write_text("", encoding="utf-8")

    alerts = [
        {
            "source": "falco",
            "scenario": "",
            "severity": "WARNING",
            "title": "Launch Sensitive Mount Container",
            "timestamp": "2026-11-19T10:46:42Z",
            "service": "unknown",
            "falco_tags": ["container", "T1610"],
            "event": {
                "container.name": None,
                "container.id": "abc12345",
                "container.image.repository": "postgres",
            },
        },
        {
            "source": "log-tail",
            "scenario": "S7",
            "severity": "WARNING",
            "title": "Grafana Anonymous Dashboard Access",
            "timestamp": "2026-11-19T10:47:02Z",
            "service": "dashboard",
        },
    ]
    raw_alerts_text = "\n".join(json.dumps(a) for a in alerts) + "\n"
    (run_dir / "alerts.jsonl").write_text(raw_alerts_text, encoding="utf-8")

    old_att_text = (
        json.dumps(dict(alerts[0], attribution="unattributed", attributed_scenario="unattributed"))
        + "\n"
        + json.dumps(dict(alerts[1], attribution="attack", attributed_scenario="S7", designated_rule=False))
        + "\n"
    )
    old_res_text = json.dumps({"include_stock_falco": True, "benign_only": False, "results": {}})
    old_rep_text = "old report\n"
    (run_dir / "alerts_attributed.jsonl").write_text(old_att_text, encoding="utf-8")
    (run_dir / "baseline1_results.json").write_text(old_res_text, encoding="utf-8")
    (run_dir / "run_report.txt").write_text(old_rep_text, encoding="utf-8")

    rc = reattribute.main([str(run_dir)])
    assert rc == 0

    # *.prev backups keep previous contents cleanly; raw files are untouched
    assert (run_dir / "alerts_attributed.jsonl.prev").read_text(encoding="utf-8") == old_att_text
    assert (run_dir / "baseline1_results.json.prev").read_text(encoding="utf-8") == old_res_text
    assert (run_dir / "run_report.txt.prev").read_text(encoding="utf-8") == old_rep_text
    assert (run_dir / "falco_alerts_raw.jsonl").read_text(encoding="utf-8") == raw_falco
    assert (run_dir / "alerts.jsonl").read_text(encoding="utf-8") == raw_alerts_text

    new_att = [
        json.loads(line)
        for line in (run_dir / "alerts_attributed.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert new_att[0]["attribution"] == "attack_collateral"
    assert new_att[0]["attributed_scenario"] == "S5"
    assert new_att[1]["attribution"] == "attack"
    assert new_att[1]["designated_rule"] is True

    new_res = json.loads((run_dir / "baseline1_results.json").read_text(encoding="utf-8"))
    assert new_res["attribution_summary"]["attack_collateral_count"] == 1
    assert new_res["attribution_summary"]["attack_count"] == 1

    report_text = (run_dir / "run_report.txt").read_text(encoding="utf-8")
    s7_line = next(line for line in report_text.splitlines() if line.strip().startswith("S7 "))
    assert "matched=1" in s7_line
    assert "postgres / Launch Sensitive Mount Container" in report_text

    printed = capsys.readouterr().out
    assert "attack_collateral" in printed
    assert "unattributed" in printed


def test_write_run_manifest_records_env_profile_and_host_versions(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[1]
    e2_env_path = repo_root / "env" / "E2.env"
    e2_values = parse_env_file(e2_env_path)

    def fake_run(cmd, capture_output=True, text=True, timeout=15):
        if cmd == ["docker", "--version"]:
            return type("Res", (), {"returncode": 0, "stdout": "Docker version 27.3.1, build test\n"})()
        if cmd == ["falco", "--version"]:
            return type("Res", (), {"returncode": 0, "stdout": "Falco version: 0.45.0\n"})()
        if cmd[:2] == ["docker", "ps"]:
            return type("Res", (), {"returncode": 0, "stdout": ""})()
        return type("Res", (), {"returncode": 1, "stdout": ""})()

    fake_os_release = tmp_path / "os-release"
    fake_os_release.write_text('PRETTY_NAME="Ubuntu 24.04.1 LTS"\n', encoding="utf-8")
    monkeypatch.setattr(harness, "_OS_RELEASE_PATH", fake_os_release)
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    manifest = harness.write_run_manifest(tmp_path, env_file=e2_env_path)
    text = manifest.read_text(encoding="utf-8")

    assert "env_id: E2" in text
    assert "container_prefix: smx" in text
    assert "host_os: Ubuntu 24.04.1 LTS" in text
    assert "kernel:" in text
    assert "docker_version: Docker version 27.3.1, build test" in text
    assert "falco_version: Falco version: 0.45.0" in text
    for key, val in e2_values.items():
        assert f"{key}={val}" in text
    assert read_prefix_from_manifest(manifest) == "smx"


def _find_working_bash() -> str | None:
    candidates = []
    if os.name == "nt":
        candidates.extend([
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ])
    which_bash = shutil.which("bash")
    if which_bash and not which_bash.lower().endswith(r"\system32\bash.exe"):
        candidates.append(which_bash)
    for cand in candidates:
        if cand and Path(cand).exists():
            return cand
    return None


def _copy_managed_tree(src_root: Path, dst_root: Path) -> None:
    rel_paths = [
        "env",
        "linux_run/set_env.sh",
        "linux_run/set_subnet.sh",
        "linux_run/preflight.sh",
        "linux_run/check_run.py",
        "docker-compose.yml",
        "docker-compose.debug.yml",
        "detection/falco-rules",
        "detection/log-tail/tailer.py",
        "services/logcollector/Dockerfile",
        "services/logcollector/fluent.conf",
        "services/database/init.sql",
        "services/dashboard/provisioning/datasources.yml",
    ]
    for rel in rel_paths:
        src = src_root / rel
        dst = dst_root / rel
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def test_set_env_roundtrip_and_leftover_refusal(tmp_path):
    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available for set_env.sh test")

    repo_root = Path(__file__).resolve().parents[1]
    _copy_managed_tree(repo_root, tmp_path)

    managed_files = [
        "docker-compose.yml",
        "docker-compose.debug.yml",
        "detection/falco-rules/s05_db_access.yaml",
        "detection/falco-rules/s06_log_tamper.yaml",
        "detection/falco-rules/s08_exfiltration.yaml",
        "detection/falco-rules/s09_credential_access.yaml",
        "detection/log-tail/tailer.py",
        "linux_run/preflight.sh",
        "linux_run/check_run.py",
        "services/logcollector/Dockerfile",
        "services/logcollector/fluent.conf",
        "services/database/init.sql",
        "services/dashboard/provisioning/datasources.yml",
    ]
    e1_snapshot = {rel: (tmp_path / rel).read_text(encoding="utf-8") for rel in managed_files}

    def run_sh(*args: str):
        snap = {
            rel: (tmp_path / rel).read_bytes()
            for rel in [*managed_files, ".env"]
            if (tmp_path / rel).exists()
        }
        had_dot_env = (tmp_path / ".env").exists()
        last = None
        for _ in range(3 if os.name == "nt" else 1):
            last = subprocess.run(
                [bash_bin, *args],
                cwd=tmp_path,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if (
                os.name == "nt"
                and last.returncode != 0
                and ("cygheap" in (last.stderr or "") or "Win32 error" in (last.stderr or ""))
            ):
                for rel, data in snap.items():
                    (tmp_path / rel).write_bytes(data)
                if not had_dot_env and (tmp_path / ".env").exists():
                    (tmp_path / ".env").unlink()
                continue
            return last
        return last

    res_e2 = run_sh("linux_run/set_env.sh", "E2")
    assert res_e2.returncode == 0, res_e2.stderr

    dot_env = parse_env_file(tmp_path / ".env")
    assert dot_env["ENV_ID"] == "E2"
    assert dot_env["CONTAINER_PREFIX"] == "smx"
    assert dot_env["WEBAPP_PORT"] == "6000"

    compose_e2 = (tmp_path / "docker-compose.yml").read_text(encoding="utf-8")
    assert "smx-webapp" in compose_e2
    assert "smx_net" in compose_e2
    assert "127.0.0.1:6000:5000" in compose_e2
    assert "LOG_DIR=/srv/smx/logs" in compose_e2
    assert "JWT_SECRET=smx_jwt_4b8e2f91c7d360a5e8b1d4f2" in compose_e2
    assert "POSTGRES_DB=smx" in compose_e2
    assert "sentinelmesh-webapp" not in compose_e2
    assert "/var/log/sentinelmesh" not in compose_e2

    s09_e2 = (tmp_path / "detection/falco-rules/s09_credential_access.yaml").read_text(encoding="utf-8")
    assert 'container.name startswith "smx-"' in s09_e2

    # Subnet switch commutes with E2 and reverts cleanly
    assert run_sh("linux_run/set_subnet.sh", "172.18").returncode == 0
    assert "172.18.0." in (tmp_path / "docker-compose.yml").read_text(encoding="utf-8")
    assert "smx-webapp" in (tmp_path / "docker-compose.yml").read_text(encoding="utf-8")

    # Switching back to E1 keeps current 172.18 subnet untouched
    assert run_sh("linux_run/set_env.sh", "E1").returncode == 0
    assert "172.18.0." in (tmp_path / "docker-compose.yml").read_text(encoding="utf-8")
    assert "sentinelmesh-webapp" in (tmp_path / "docker-compose.yml").read_text(encoding="utf-8")

    # Restoring subnet produces byte-identical E1 files
    assert run_sh("linux_run/set_subnet.sh", "172.30").returncode == 0
    for rel, original in e1_snapshot.items():
        assert (tmp_path / rel).read_text(encoding="utf-8") == original

    # Refuses to finish when a leftover deployment value cannot be cleared by rewriting s05
    s05 = tmp_path / "detection/falco-rules/s05_db_access.yaml"
    s05.write_text(s05.read_text(encoding="utf-8") + "\n# leftover /var/log/sentinelmesh\n", encoding="utf-8")
    res_fail = run_sh("linux_run/set_env.sh", "E2")
    assert res_fail.returncode != 0
    assert "LEFTOVER" in res_fail.stderr


# ---------------------------------------------------------------------------
# A2b: F14 (benign action limit), F15 (no window while busy), F16 (report checks)
# ---------------------------------------------------------------------------


def _make_scripts(tmp_path, n=2):
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    for _, fname, _ in harness.DEFAULT_ATTACK_ORDER[:n]:
        (scripts_dir / fname).write_text("exit 0\n", encoding="utf-8")
    return scripts_dir


def test_f15_default_busy_timeout_is_150s():
    import inspect

    assert harness.BENIGN_BUSY_TIMEOUT_SECONDS == 150.0
    sig = inspect.signature(harness.run_attack_scripts)
    assert sig.parameters["busy_timeout"].default == 150.0


def test_f15_busy_past_limit_stops_run_and_never_opens_window(tmp_path, monkeypatch):
    scripts_dir = _make_scripts(tmp_path)
    lock_path = tmp_path / "attack.lock"
    busy_path = Path(f"{lock_path}.busy")
    busy_path.write_text("", encoding="utf-8")  # never cleared
    clock = {"t": 0.0}
    fired = []

    monkeypatch.setattr(harness.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    monkeypatch.setattr(harness.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(harness.subprocess, "run", lambda *a, **k: fired.append(a))

    with pytest.raises(harness.BenignActionStillRunning) as ei:
        harness.run_attack_scripts(scripts_dir, lock_path=lock_path)

    assert "benign action still running; window not opened" in str(ei.value)
    assert fired == []  # attack script never fired
    assert ei.value.windows == {}  # no window recorded
    assert 150 <= ei.value.waited_s < 151
    assert not lock_path.exists()  # lock released


def test_f15_busy_clearing_before_limit_is_recorded_per_scenario(tmp_path, monkeypatch):
    scripts_dir = _make_scripts(tmp_path)
    lock_path = tmp_path / "attack.lock"
    busy_path = Path(f"{lock_path}.busy")
    busy_path.write_text("", encoding="utf-8")
    clock = {"t": 0.0}
    runs = []

    def fake_sleep(secs):
        clock["t"] += secs
        if busy_path.exists() and clock["t"] >= 120.0:  # clears after 120 s (< 150)
            busy_path.unlink()

    def fake_run(cmd, timeout=30, capture_output=True, text=True):
        runs.append(Path(cmd[1]).name)
        return type("Res", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(harness.time, "sleep", fake_sleep)
    monkeypatch.setattr(harness.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    windows, _ = harness.run_attack_scripts(scripts_dir, lock_path=lock_path)
    assert len(runs) == 2
    assert 120.0 <= windows["S1"]["busy_wait_s"] < 121.0
    assert windows["S2"]["busy_wait_s"] == 0.0  # busy file already gone
    assert json.loads(json.dumps(windows))["S1"]["busy_wait_s"] == windows["S1"]["busy_wait_s"]


def _benign_prefix(tmp_path):
    """Copy of benign_workload.sh up to the main loop, so its functions can be sourced."""
    repo = Path(__file__).resolve().parent.parent
    d = tmp_path / "linux_run"
    d.mkdir()
    shutil.copy(repo / "linux_run" / "lab_env.sh", d / "lab_env.sh")
    text = (repo / "linux_run" / "benign_workload.sh").read_text(encoding="utf-8")
    prefix = text.split("START_EPOCH=$(now_epoch)")[0]
    (d / "benign_prefix.sh").write_text(prefix, encoding="utf-8")
    return d / "benign_prefix.sh"


@pytest.mark.skipif(
    shutil.which("timeout") is None or shutil.which("bash") is None,
    reason="needs bash and coreutils timeout (Linux)",
)
def test_f14_benign_action_is_cut_at_limit_and_logged_timed_out(tmp_path):
    import time

    prefix = _benign_prefix(tmp_path)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_docker = fake_bin / "docker"
    fake_docker.write_text(
        '#!/usr/bin/env bash\n'
        'case "$*" in *slow*) sleep 30;; esac\n'
        'exit 0\n',
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)

    out = tmp_path / "out"
    script = (
        f'. "{prefix}" --duration 1\n'
        'run_docker_exec_logged c1 slow_action slow\n'
        'run_docker_exec_logged c1 quick_action quick\n'
    )
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "OUT": str(out),
        "BENIGN_ACTION_TIMEOUT": "2",
    }
    t0 = time.monotonic()
    proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=25)
    elapsed = time.monotonic() - t0
    assert proc.returncode == 0, proc.stderr
    assert elapsed < 15  # cut off long before the 30 s fake command ends

    rows = [json.loads(l) for l in (out / "benign_actions.jsonl").read_text().splitlines()]
    slow = next(r for r in rows if r["action"] == "slow_action")
    quick = next(r for r in rows if r["action"] == "quick_action")
    assert slow["timed_out"] is True
    assert slow["start"] and slow["end"] and slow["end"] >= slow["start"]
    assert "timed_out" not in quick  # flag only on cut-off actions


def test_f14_every_benign_command_is_time_limited():
    repo = Path(__file__).resolve().parent.parent
    text = (repo / "linux_run" / "benign_workload.sh").read_text(encoding="utf-8")
    assert 'BENIGN_ACTION_TIMEOUT="${BENIGN_ACTION_TIMEOUT:-90}"' in text
    import re

    for line in text.splitlines():
        stripped = line.strip()
        if re.match(r"^(MSYS_NO_PATHCONV=1 )?(docker exec|curl)\b", stripped) or re.search(
            r"\$\(curl\b", stripped
        ):
            pytest.fail(f"unlimited benign command: {stripped}")


def _write_run(tmp_path, name, windows, pauses, busy=None):
    d = tmp_path / name
    d.mkdir()
    (d / "alerts.jsonl").write_text("", encoding="utf-8")
    (d / "alerts_attributed.jsonl").write_text("", encoding="utf-8")
    (d / "baseline1_results.json").write_text(
        json.dumps(
            {
                "benign_only": False,
                "single_scenario_pass_count": 0,
                "single_scenario_total": 0,
                "s10_chain_all_stages_fired": None,
                "results": {},
            }
        ),
        encoding="utf-8",
    )
    wins = {}
    for i in range(windows):
        wins[f"S{i + 1}"] = {
            "start": "2026-11-21T14:00:00Z",
            "end": "2026-11-21T14:00:05Z",
            "busy_wait_s": (busy or {}).get(f"S{i + 1}", 0.0),
        }
    (d / "scenario_windows.json").write_text(json.dumps(wins), encoding="utf-8")
    lines = [json.dumps({"start": "t", "end": "t", "container": "", "action": "pause"})] * pauses
    lines.append(json.dumps({"start": "t", "end": "t", "container": "host", "action": "outbound_https"}))
    (d / "benign_actions.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return d


def _run_check(check_run, monkeypatch, capsys, d):
    import sys

    monkeypatch.setattr(sys, "argv", ["check_run.py", str(d)])
    code = 0
    try:
        check_run.main()
    except SystemExit as exc:
        code = exc.code
    return code, capsys.readouterr().out


def test_f16_check_run_warns_on_long_busy_wait(tmp_path, monkeypatch, capsys):
    from linux_run import check_run

    d = _write_run(tmp_path, "r1", windows=2, pauses=2, busy={"S2": 61.0})
    code, out = _run_check(check_run, monkeypatch, capsys, d)
    assert "S2 waited 61.0s for a benign action" in out
    assert code == 2


def test_f16_check_run_busy_wait_at_60s_is_not_flagged(tmp_path, monkeypatch, capsys):
    from linux_run import check_run

    d = _write_run(tmp_path, "r2", windows=2, pauses=2, busy={"S1": 60.0})
    _, out = _run_check(check_run, monkeypatch, capsys, d)
    assert "waited" not in out


def test_f16_check_run_warns_when_pause_count_differs_from_windows(tmp_path, monkeypatch, capsys):
    from linux_run import check_run

    d = _write_run(tmp_path, "r3", windows=29, pauses=24)
    code, out = _run_check(check_run, monkeypatch, capsys, d)
    assert "pause entries (24) differ from scenario windows (29)" in out
    assert code == 2

    ok = _write_run(tmp_path, "r4", windows=3, pauses=3)
    _, out_ok = _run_check(check_run, monkeypatch, capsys, ok)
    assert "differ from scenario windows" not in out_ok


# ---------------------------------------------------------------------------
# A2b-1: F14b inner container timeout + E1/E2 database healthcheck check
# ---------------------------------------------------------------------------


def _run_bash_with_retry(bash_bin: str, script: str, env: dict, cwd: Path, timeout: int = 30):
    last = None
    for _ in range(3 if os.name == "nt" else 1):
        last = subprocess.run(
            [bash_bin, "-c", script],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if (
            os.name == "nt"
            and last.returncode != 0
            and ("cygheap" in (last.stderr or "") or "Win32 error" in (last.stderr or ""))
        ):
            continue
        return last
    return last


def test_f14b_inner_container_timeout_on_pkg_update_and_pg_dump(tmp_path):
    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available")

    prefix = _benign_prefix(tmp_path)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    calls_log = tmp_path / "docker_calls.txt"
    fake_docker = fake_bin / "docker"
    fake_docker.write_text(
        '#!/usr/bin/env bash\n'
        f'printf "%s\\n" "$*" >> "{calls_log.as_posix()}"\n'
        'exit 0\n',
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)

    out = tmp_path / "out"
    path_prefix = str(fake_bin)
    if os.name == "nt":
        git_usr_bin = str(Path(bash_bin).parent.parent / "usr" / "bin")
        git_bin = str(Path(bash_bin).parent)
        path_prefix = f"{path_prefix};{git_usr_bin};{git_bin}"
        sep = ";"
    else:
        sep = ":"

    script = (
        f'. "{prefix}" --duration 1\n'
        'echo "INNER=$BENIGN_ACTION_INNER_TIMEOUT"\n'
        'do_pkg_index_update\n'
        'do_pg_dump\n'
    )
    env = {
        **os.environ,
        "PATH": f"{path_prefix}{sep}{os.environ['PATH']}",
        "OUT": str(out),
    }
    proc = _run_bash_with_retry(bash_bin, script, env=env, cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "INNER=85" in proc.stdout

    recorded = calls_log.read_text(encoding="utf-8").splitlines()
    assert any(
        line == "exec sentinelmesh-database timeout -s KILL 85 apk update"
        for line in recorded
    ), f"missing expected inner timeout on apk update: {recorded}"
    assert any(
        "exec -e PGPASSWORD=" in line
        and "sentinelmesh-webapp" in line
        and 'timeout -s KILL "85" pg_dump' in line
        for line in recorded
    ), f"missing expected inner timeout on pg_dump: {recorded}"

    # Verify run_limited treats both 124 and 137 (SIGKILL) as timed_out
    fail_137 = fake_bin / "fail_137"
    fail_137.write_text("#!/usr/bin/env bash\nexit 137\n", encoding="utf-8")
    fail_137.chmod(0o755)
    out_sig = tmp_path / "out_sig"
    sig_script = (
        f'. "{prefix}" --duration 1\n'
        'begin_benign_action || exit 1\n'
        'run_limited fail_137\n'
        'end_benign_action\n'
        'log_action "smx-database" "pkg_index_update" "2026-11-26T00:00:00Z" "2026-11-26T00:01:25Z"\n'
    )
    proc_sig = _run_bash_with_retry(
        bash_bin,
        sig_script,
        env={**env, "OUT": str(out_sig)},
        cwd=tmp_path,
    )
    assert proc_sig.returncode == 0, proc_sig.stderr
    row = json.loads((out_sig / "benign_actions.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert row["timed_out"] is True


def test_f14b_inner_timeout_kills_in_container_command_before_outer_timeout(tmp_path):
    """Simulate slow inner apk update / pg_dump: inner timeout -s KILL stops them at inner limit."""
    bash_bin = _find_working_bash()
    if bash_bin is None or (
        shutil.which("timeout") is None
        and not (os.name == "nt" and (Path(bash_bin).parent.parent / "usr" / "bin" / "timeout.exe").exists())
    ):
        pytest.skip("needs bash and coreutils timeout")

    import time

    prefix = _benign_prefix(tmp_path)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    # Execute container command arguments locally so inner `timeout -s KILL` runs.
    fake_docker = fake_bin / "docker"
    fake_docker.write_text(
        '#!/usr/bin/env bash\n'
        'if [ "$1" = "exec" ]; then\n'
        '  shift\n'
        '  while [ "$#" -gt 0 ] && [ "$1" = "-e" ]; do\n'
        '    shift 2\n'
        '  done\n'
        '  shift\n'
        '  exec "$@"\n'
        'fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    for cmd_name in ("apk", "pg_dump"):
        stub = fake_bin / cmd_name
        stub.write_text("#!/usr/bin/env bash\nsleep 30\n", encoding="utf-8")
        stub.chmod(0o755)

    out = tmp_path / "out"
    sep = ";" if os.name == "nt" else ":"
    path_parts = [str(fake_bin)]
    if os.name == "nt":
        path_parts.append(str(Path(bash_bin).parent.parent / "usr" / "bin"))
    path_parts.append(os.environ["PATH"])

    env = {
        **os.environ,
        "PATH": sep.join(path_parts),
        "OUT": str(out),
        "BENIGN_ACTION_TIMEOUT": "10",
        "BENIGN_ACTION_INNER_TIMEOUT": "1",
    }
    t0 = time.monotonic()
    proc = _run_bash_with_retry(
        bash_bin,
        f'. "{prefix}" --duration 1\ndo_pkg_index_update\ndo_pg_dump\n',
        env=env,
        cwd=tmp_path,
        timeout=25,
    )
    elapsed = time.monotonic() - t0
    assert proc.returncode == 0, proc.stderr
    assert elapsed < 8  # stopped by 1s inner limits long before two 10s outer limits or 30s sleeps
    rows = [json.loads(line) for line in (out / "benign_actions.jsonl").read_text(encoding="utf-8").splitlines()]
    pkg = next(r for r in rows if r["action"] == "pkg_index_update")
    dump = next(r for r in rows if r["action"] == "pg_dump")
    assert pkg["timed_out"] is True
    assert dump["timed_out"] is True


def test_a2b1_database_healthcheck_uses_env_values_in_e1_and_e2(tmp_path):
    """Finding 2: database healthcheck and POSTGRES_* env match E1 and E2 profiles."""
    import re
    import yaml

    repo_root = Path(__file__).resolve().parents[1]
    e1_env = parse_env_file(repo_root / "env" / "E1.env")
    e2_env = parse_env_file(repo_root / "env" / "E2.env")

    compose_e1 = yaml.safe_load((repo_root / "docker-compose.yml").read_text(encoding="utf-8"))
    db_e1 = compose_e1["services"]["database"]
    db_e1_env = dict(item.split("=", 1) for item in db_e1["environment"])
    assert db_e1_env["POSTGRES_DB"] == e1_env["DB_NAME"]
    assert db_e1_env["POSTGRES_USER"] == e1_env["DB_USER"]
    assert db_e1_env["POSTGRES_PASSWORD"] == e1_env["DB_PASS"]
    hc_e1 = " ".join(db_e1["healthcheck"]["test"])
    assert f"pg_isready -U {e1_env['DB_USER']} -d {e1_env['DB_NAME']}" in hc_e1

    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available for set_env.sh E2 check")

    _copy_managed_tree(repo_root, tmp_path)
    last = None
    for _ in range(3 if os.name == "nt" else 1):
        last = subprocess.run(
            [bash_bin, "linux_run/set_env.sh", "E2"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if not (os.name == "nt" and last.returncode != 0 and ("cygheap" in (last.stderr or "") or "Win32 error" in (last.stderr or ""))):
            break
    assert last.returncode == 0, last.stderr

    compose_e2 = yaml.safe_load((tmp_path / "docker-compose.yml").read_text(encoding="utf-8"))
    db_e2 = compose_e2["services"]["database"]
    db_e2_env = dict(item.split("=", 1) for item in db_e2["environment"])
    assert db_e2_env["POSTGRES_DB"] == e2_env["DB_NAME"]
    assert db_e2_env["POSTGRES_USER"] == e2_env["DB_USER"]
    assert db_e2_env["POSTGRES_PASSWORD"] == e2_env["DB_PASS"]
    hc_e2 = " ".join(db_e2["healthcheck"]["test"])
    assert f"pg_isready -U {e2_env['DB_USER']} -d {e2_env['DB_NAME']}" in hc_e2
    assert not re.search(rf"\b{re.escape(e1_env['DB_NAME'])}\b", hc_e2)


def test_set_env_and_set_subnet_preserve_file_permissions(tmp_path):
    """A2b-2: rewritten files remain world-readable and keep git execute bits across E2/E1/subnet switches."""
    import stat

    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available")

    repo_root = Path(__file__).resolve().parents[1]
    _copy_managed_tree(repo_root, tmp_path)

    managed_files = [
        "docker-compose.yml",
        "docker-compose.debug.yml",
        "detection/falco-rules/s05_db_access.yaml",
        "detection/falco-rules/s06_log_tamper.yaml",
        "detection/falco-rules/s08_exfiltration.yaml",
        "detection/falco-rules/s09_credential_access.yaml",
        "detection/log-tail/tailer.py",
        "linux_run/preflight.sh",
        "linux_run/check_run.py",
        "services/logcollector/Dockerfile",
        "services/logcollector/fluent.conf",
        "services/database/init.sql",
        "services/dashboard/provisioning/datasources.yml",
    ]

    git_ls = subprocess.run(
        ["git", "ls-files", "--stage", *managed_files],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert git_ls.returncode == 0, git_ls.stderr
    expected_exec = {}
    for line in git_ls.stdout.splitlines():
        meta, path = line.split("\t", 1)
        git_mode = meta.split()[0]
        expected_exec[path] = git_mode == "100755"
    assert set(expected_exec) == set(managed_files)
    assert expected_exec["linux_run/preflight.sh"] is True
    assert expected_exec["services/database/init.sql"] is False

    for rel, is_exec in expected_exec.items():
        os.chmod(tmp_path / rel, 0o755 if is_exec else 0o644)

    def check_modes(stage: str) -> None:
        if os.name != "nt":
            for rel, is_exec in expected_exec.items():
                mode = (tmp_path / rel).stat().st_mode & 0o777
                assert mode & stat.S_IROTH, f"[{stage}] {rel} not readable by others: {oct(mode)}"
                assert bool(mode & stat.S_IXUSR) == is_exec, (
                    f"[{stage}] {rel} executable bit mismatch: {oct(mode)} vs exec={is_exec}"
                )
                assert mode == (0o755 if is_exec else 0o644), f"[{stage}] {rel} unexpected mode {oct(mode)}"
            dot_env_mode = (tmp_path / ".env").stat().st_mode & 0o777
            assert dot_env_mode & stat.S_IROTH, f"[{stage}] .env not readable by others: {oct(dot_env_mode)}"
        else:
            # Verify via MSYS2 stat under Git Bash that non-shebang data/YAML files are not 0600 and preflight stays +x
            data_files = [
                rel
                for rel in managed_files
                if not rel.endswith(".py")
            ]
            stat_cmd = "stat -c '%a %n' " + " ".join(f'"{r}"' for r in [*data_files, ".env"])
            proc = _run_bash_with_retry(bash_bin, stat_cmd, env=os.environ.copy(), cwd=tmp_path)
            assert proc.returncode == 0, proc.stderr
            for line in proc.stdout.splitlines():
                mode_str, rel = line.split(" ", 1)
                mode_int = int(mode_str, 8)
                assert mode_int & 0o004, f"[{stage}] {rel} not readable by others in MSYS2: {mode_str}"
                if rel != ".env" and rel in expected_exec:
                    if expected_exec[rel]:
                        assert mode_int & 0o100, f"[{stage}] {rel} lost +x: {mode_str}"
                    else:
                        assert not (mode_int & 0o100), f"[{stage}] {rel} gained +x: {mode_str}"

    for stage, cmd in [
        ("E2", "umask 077 && bash linux_run/set_env.sh E2"),
        ("E2+subnet", "umask 077 && bash linux_run/set_subnet.sh 172.18"),
        ("E1", "umask 077 && bash linux_run/set_env.sh E1"),
        ("E1+subnet", "umask 077 && bash linux_run/set_subnet.sh 172.30"),
    ]:
        snap = {
            rel: (tmp_path / rel).read_bytes()
            for rel in [*managed_files, ".env"]
            if (tmp_path / rel).exists()
        }
        proc = _run_bash_with_retry(bash_bin, cmd, env=os.environ.copy(), cwd=tmp_path, timeout=60)
        if proc.returncode != 0:
            for rel, data in snap.items():
                (tmp_path / rel).write_bytes(data)
        assert proc.returncode == 0, f"{stage} failed: {proc.stderr}"
        check_modes(stage)


# ---------------------------------------------------------------------------
# A2b-3: F17 (pinned/pre-pulled helper images), F18 (rc tracking), F19 (benign stop)
# ---------------------------------------------------------------------------


def test_f17_helper_images_pinned_prepulled_and_preflight_checked(tmp_path):
    """F17: S5 uses pinned DB base image and fails non-zero when psql fails; reset pulls and preflight checks S5+S29 images."""
    repo_root = Path(__file__).resolve().parents[1]
    s5_expected_img = (
        "postgres:15-alpine@sha256:23799e521dee9265a8b388ecf3bc0f1eaa34b95be67f5a76af4f8f6adb44c720"
    )
    s29_expected_img = (
        "alpine:3.19@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1"
    )

    db_df = (repo_root / "services" / "database" / "Dockerfile").read_text(encoding="utf-8")
    dbg_dc = (repo_root / "docker-compose.debug.yml").read_text(encoding="utf-8")
    assert s5_expected_img in db_df
    assert s29_expected_img in dbg_dc

    s5_text = (repo_root / "attack_scripts" / "scenario5_db_connection.sh").read_text(encoding="utf-8")
    assert s5_expected_img in s5_text

    reset_text = (repo_root / "reset_lab.sh").read_text(encoding="utf-8")
    preflight_text = (repo_root / "linux_run" / "preflight.sh").read_text(encoding="utf-8")
    for img in (s5_expected_img, s29_expected_img):
        assert img in reset_text
        assert img in preflight_text
    assert "docker pull" in reset_text
    assert "docker image inspect" in preflight_text

    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_docker = fake_bin / "docker"
    # Fail on `docker run` (simulating failed S5 psql/pull) and on `docker image inspect` when MISSING_IMG matches.
    fake_docker.write_text(
        '#!/usr/bin/env bash\n'
        'if [ "$1" = "network" ]; then exit 0; fi\n'
        'if [ "$1" = "run" ]; then echo "psql: connection failed" >&2; exit 2; fi\n'
        'if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then\n'
        '  if [ "$3" = "${MISSING_IMG:-}" ]; then exit 1; fi\n'
        '  exit 0\n'
        'fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)

    sep = ";" if os.name == "nt" else ":"
    env = {
        **os.environ,
        "PATH": f"{fake_bin}{sep}{os.environ['PATH']}",
    }

    # S5 script must exit non-zero (not print success and exit 0) when docker run/psql fails.
    s5_proc = _run_bash_with_retry(
        bash_bin,
        f'bash "{(repo_root / "attack_scripts" / "scenario5_db_connection.sh").as_posix()}"',
        env=env,
        cwd=repo_root,
    )
    assert s5_proc.returncode == 2
    assert "Connection attempt completed" not in s5_proc.stdout

    # Check preflight section 8 directly fails when either S5 or S29 image is missing.
    section8 = (
        "FAIL=0\n"
        "ok() { echo \"OK $*\"; }\n"
        "bad() { echo \"FAIL $*\"; FAIL=1; }\n"
        + preflight_text.split('echo "== 8. Attack helper images"', 1)[1].split("echo\n[ $FAIL", 1)[0]
        + "\nexit $FAIL\n"
    )
    for missing in (s5_expected_img, s29_expected_img):
        pf_proc = _run_bash_with_retry(
            bash_bin,
            section8,
            env={**env, "MISSING_IMG": missing},
            cwd=repo_root,
        )
        assert pf_proc.returncode != 0
        assert f"FAIL missing attack helper image: {missing}" in pf_proc.stdout

    pf_ok = _run_bash_with_retry(bash_bin, section8, env=env, cwd=repo_root)
    assert pf_ok.returncode == 0, pf_ok.stdout


def test_f18_harness_records_rc_and_check_run_warns_nonzero_rc(tmp_path, monkeypatch, capsys):
    """F18: run_attack_scripts stores each script exit code as rc; check_run.py warns on non-zero rc."""
    import subprocess as real_subprocess
    from linux_run import check_run

    scripts_dir = _make_scripts(tmp_path, n=3)
    lock_path = tmp_path / "attack.lock"

    def fake_run(cmd, timeout=30, capture_output=True, text=True):
        name = Path(cmd[1]).name
        if "scenario2_" in name:
            return type("Res", (), {"stdout": "", "stderr": "boom", "returncode": 2})()
        if "scenario3_" in name:
            raise real_subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        return type("Res", (), {"stdout": "ok", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(harness.time, "sleep", lambda _s: None)
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    windows, _ = harness.run_attack_scripts(scripts_dir, lock_path=lock_path)
    assert windows["S1"]["rc"] == 0
    assert windows["S2"]["rc"] == 2
    assert windows["S3"]["rc"] == 124

    # Check non-locked path also records rc
    windows_nolock, _ = harness.run_attack_scripts(scripts_dir, lock_path=None)
    assert windows_nolock["S2"]["rc"] == 2

    # check_run.py flags non-zero rc in scenario_windows.json
    d_bad = _write_run(tmp_path, "run_bad_rc", windows=2, pauses=2)
    win_data = json.loads((d_bad / "scenario_windows.json").read_text(encoding="utf-8"))
    win_data["S1"]["rc"] = 0
    win_data["S2"]["rc"] = 2
    (d_bad / "scenario_windows.json").write_text(json.dumps(win_data), encoding="utf-8")

    code, out = _run_check(check_run, monkeypatch, capsys, d_bad)
    assert code == 2
    assert "S2: rc=2" in out
    assert "S2 attack script exited non-zero (rc=2)" in out

    # All rc=0 produces no exit-code review warning
    d_ok = _write_run(tmp_path, "run_ok_rc", windows=2, pauses=2)
    win_ok = json.loads((d_ok / "scenario_windows.json").read_text(encoding="utf-8"))
    for w in win_ok.values():
        w["rc"] = 0
    (d_ok / "scenario_windows.json").write_text(json.dumps(win_ok), encoding="utf-8")
    _, out_ok = _run_check(check_run, monkeypatch, capsys, d_ok)
    assert "exited non-zero" not in out_ok


def test_f19_stop_benign_workload_waits_for_busy_and_cleans_locks(tmp_path, monkeypatch):
    """F19: stop_benign_workload waits up to 95 s for busy file to clear before stopping and removes locks."""
    assert harness.BENIGN_STOP_WAIT_SECONDS == 95.0

    # 1. Busy clears at 15 s -> waits before sending SIGTERM, does not kill, logs and removes lock/busy
    lock1 = tmp_path / "run1" / "attack.lock"
    lock1.parent.mkdir()
    lock1.write_text("S29\n", encoding="utf-8")
    busy1 = Path(f"{lock1}.busy")
    busy1.write_text("", encoding="utf-8")

    clock = {"t": 0.0}
    events = []

    class FakeProc:
        def __init__(self, exit_on_term=True):
            self.exit_on_term = exit_on_term
            self.rc = None

        def poll(self):
            return self.rc

        def send_signal(self, sig):
            events.append(("sig", sig, clock["t"], busy1.exists()))
            if self.exit_on_term:
                self.rc = 0

        def wait(self, timeout=None):
            if self.rc is None:
                clock["t"] += timeout or 0
                raise subprocess.TimeoutExpired(cmd="benign", timeout=timeout)
            return self.rc

        def kill(self):
            events.append(("kill", clock["t"]))
            self.rc = -9

    def fake_sleep_clear(secs):
        clock["t"] += secs
        if busy1.exists() and clock["t"] >= 15.0:
            busy1.unlink()

    monkeypatch.setattr(harness.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(harness.time, "sleep", fake_sleep_clear)

    proc1 = FakeProc()
    harness.stop_benign_workload(proc1, lock1)
    assert len(events) == 1
    assert events[0][0] == "sig"
    assert events[0][2] >= 15.0  # waited for busy to clear before stopping
    assert events[0][3] is False  # busy file was cleared before SIGTERM
    assert not lock1.exists()
    assert not busy1.exists()

    # 2. Busy never clears -> stops waiting at 95 s and cleans up attack.lock and attack.lock.busy
    lock2 = tmp_path / "run2" / "attack.lock"
    lock2.parent.mkdir()
    lock2.write_text("S29\n", encoding="utf-8")
    busy2 = Path(f"{lock2}.busy")
    busy2.write_text("", encoding="utf-8")
    clock["t"] = 0.0
    events.clear()
    monkeypatch.setattr(harness.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))

    proc2 = FakeProc(exit_on_term=False)
    harness.stop_benign_workload(proc2, lock2)
    assert any(e[0] == "sig" and 95.0 <= e[2] < 96.0 for e in events)
    assert any(e[0] == "kill" for e in events)
    assert not lock2.exists()
    assert not busy2.exists()


def test_f20_attack_script_timeout_is_90s_and_recorded_in_manifest(tmp_path, monkeypatch):
    """F20: per-script timeout defaults to 90 s, preserves rc=124, and is recorded in run_manifest.txt."""
    import inspect
    import subprocess as real_subprocess

    assert harness.ATTACK_SCRIPT_TIMEOUT_SECONDS == 90
    sig = inspect.signature(harness.run_attack_scripts)
    assert sig.parameters["script_timeout"].default == 90

    scripts_dir = _make_scripts(tmp_path, n=1)
    chain_script = scripts_dir / "scenario10_chain.sh"
    chain_script.write_text("exit 0\n", encoding="utf-8")

    observed_timeouts = []
    logged = []

    def fake_run(cmd, timeout=None, capture_output=True, text=True):
        observed_timeouts.append((Path(cmd[1]).name, timeout))
        if Path(cmd[1]).name == "scenario10_chain.sh":
            raise real_subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        return type("Res", (), {"stdout": "", "stderr": "", "returncode": 0})()

    monkeypatch.setattr(harness.time, "sleep", lambda _s: None)
    monkeypatch.setattr(harness.subprocess, "run", fake_run)
    monkeypatch.setattr(harness, "log", logged.append)

    windows, _ = harness.run_attack_scripts(scripts_dir, chain_script=chain_script.name)
    assert observed_timeouts == [("scenario1_sqli.sh", 90), ("scenario10_chain.sh", 90)]
    assert windows["S1"]["rc"] == 0
    assert windows["S10"]["rc"] == 124
    assert any("timed out after 90s" in msg for msg in logged)

    monkeypatch.setattr(
        harness.subprocess,
        "run",
        lambda *a, **k: type("Res", (), {"returncode": 1, "stdout": ""})(),
    )
    manifest = harness.write_run_manifest(tmp_path)
    assert "attack_script_timeout_s: 90\n" in manifest.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# A3a: E3 profile (rootful Podman via Docker-compatible API)
# ---------------------------------------------------------------------------


def test_a3a_e3_env_profile_and_docker_host_only_under_e3(monkeypatch):
    """E3 defines Podman/rotated values, and DOCKER_HOST is set only under E3."""
    from linux_run.lab_env import PODMAN_DOCKER_HOST, lab_env_context, load_lab_env

    repo_root = Path(__file__).resolve().parents[1]
    e1 = parse_env_file(repo_root / "env" / "E1.env")
    e2 = parse_env_file(repo_root / "env" / "E2.env")
    e3 = parse_env_file(repo_root / "env" / "E3.env")

    assert e3["ENV_ID"] == "E3"
    assert e3["CONTAINER_ENGINE"] == "podman"
    assert "CONTAINER_ENGINE" not in e1
    assert "CONTAINER_ENGINE" not in e2
    assert e3["CONTAINER_PREFIX"] == "sme3"
    assert e3["LAB_NET_NAME"] == "sme3_net"
    assert e3["LOG_DIR"] == "/srv/sme3/logs"
    assert (e3["WEBAPP_PORT"], e3["AUTHSERVICE_PORT"], e3["POSTGRES_PORT"], e3["GRAFANA_PORT"], e3["FLUENTD_PORT"]) == (
        "7000", "7001", "7432", "3400", "26224"
    )
    for key in ("DB_PASS", "JWT_SECRET", "TEST_PASS", "DB_NAME", "CONTAINER_PREFIX", "LAB_NET_NAME", "LOG_DIR"):
        assert e3[key] != e1[key] and e3[key] != e2[key]
    for kept in ("AUTH_DEFAULT_USER", "AUTH_DEFAULT_PASS", "GRAFANA_ADMIN_USER", "GRAFANA_ADMIN_PASS"):
        assert e3[kept] == e1[kept] == e2[kept]

    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("SM_ENV_FILE", raising=False)

    env_e1 = load_lab_env(repo_root, env_file=repo_root / "env" / "E1.env")
    env_e2 = load_lab_env(repo_root, env_file=repo_root / "env" / "E2.env")
    env_e3 = load_lab_env(repo_root, env_file=repo_root / "env" / "E3.env")

    assert env_e1["CONTAINER_ENGINE"] == "docker" and "DOCKER_HOST" not in env_e1
    assert env_e2["CONTAINER_ENGINE"] == "docker" and "DOCKER_HOST" not in env_e2
    assert env_e3["CONTAINER_ENGINE"] == "podman" and env_e3["DOCKER_HOST"] == PODMAN_DOCKER_HOST

    with lab_env_context(env_e1):
        assert "DOCKER_HOST" not in os.environ
    with lab_env_context(env_e3):
        assert os.environ.get("DOCKER_HOST") == PODMAN_DOCKER_HOST
    assert "DOCKER_HOST" not in os.environ

    bash_bin = _find_working_bash()
    if bash_bin is not None:
        base_env = {k: v for k, v in os.environ.items() if k not in ("DOCKER_HOST", "CONTAINER_ENGINE", "SM_ENV_FILE")}
        for prof, want_engine, want_host in (
            ("E1", "docker", ""),
            ("E3", "podman", PODMAN_DOCKER_HOST),
            ("E2", "docker", ""),
        ):
            proc = _run_bash_with_retry(
                bash_bin,
                f'SM_ENV_FILE=env/{prof}.env; . linux_run/lab_env.sh; printf "%s|%s\\n" "$CONTAINER_ENGINE" "${{DOCKER_HOST:-}}"',
                env=base_env,
                cwd=repo_root,
            )
            assert proc.returncode == 0, proc.stderr
            assert proc.stdout.strip() == f"{want_engine}|{want_host}"

        # Same-shell re-sourcing E3 -> E1 clears lab_env-managed DOCKER_HOST.
        same_shell = _run_bash_with_retry(
            bash_bin,
            'SM_ENV_FILE=env/E3.env; . linux_run/lab_env.sh; e3="${CONTAINER_ENGINE}|${DOCKER_HOST:-}"; '
            'SM_ENV_FILE=env/E1.env; . linux_run/lab_env.sh; e1="${CONTAINER_ENGINE}|${DOCKER_HOST:-}"; '
            'printf "%s :: %s\\n" "$e3" "$e1"',
            env=base_env,
            cwd=repo_root,
        )
        assert same_shell.returncode == 0, same_shell.stderr
        assert same_shell.stdout.strip() == f"podman|{PODMAN_DOCKER_HOST} :: docker|"


def test_a3a_set_env_e1_e3_e2_e1_roundtrip_selinux_and_byte_identical(tmp_path):
    """Roundtrip E1 -> E3 -> E2 -> E1 leaves E1 byte-identical, keeps E2 identical, and applies :ro,Z only to E3 bind mounts."""
    import stat

    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available")

    repo_root = Path(__file__).resolve().parents[1]
    _copy_managed_tree(repo_root, tmp_path)
    shutil.copy2(repo_root / "linux_run" / "lab_env.sh", tmp_path / "linux_run" / "lab_env.sh")
    shutil.copy2(repo_root / "linux_run" / "lab_env.py", tmp_path / "linux_run" / "lab_env.py")

    managed_files = [
        "docker-compose.yml",
        "docker-compose.debug.yml",
        "detection/falco-rules/s05_db_access.yaml",
        "detection/falco-rules/s06_log_tamper.yaml",
        "detection/falco-rules/s08_exfiltration.yaml",
        "detection/falco-rules/s09_credential_access.yaml",
        "detection/log-tail/tailer.py",
        "linux_run/preflight.sh",
        "linux_run/check_run.py",
        "services/logcollector/Dockerfile",
        "services/logcollector/fluent.conf",
        "services/database/init.sql",
        "services/dashboard/provisioning/datasources.yml",
    ]
    e1_snapshot = {rel: (tmp_path / rel).read_bytes() for rel in managed_files}
    clean_env = {k: v for k, v in os.environ.items() if k not in ("DOCKER_HOST", "CONTAINER_ENGINE", "SM_ENV_FILE")}

    # Capture reference direct E1 -> E2 outputs first
    assert _run_bash_with_retry(bash_bin, "bash linux_run/set_env.sh E2", env=clean_env, cwd=tmp_path).returncode == 0
    e2_snapshot = {rel: (tmp_path / rel).read_bytes() for rel in managed_files}
    assert _run_bash_with_retry(bash_bin, "bash linux_run/set_env.sh E1", env=clean_env, cwd=tmp_path).returncode == 0
    for rel, orig in e1_snapshot.items():
        assert (tmp_path / rel).read_bytes() == orig

    # E1 -> E3 under restrictive umask
    res_e3 = _run_bash_with_retry(bash_bin, "umask 077 && bash linux_run/set_env.sh E3", env=clean_env, cwd=tmp_path)
    assert res_e3.returncode == 0, res_e3.stderr

    compose_e3 = (tmp_path / "docker-compose.yml").read_text(encoding="utf-8")
    assert "sme3-webapp" in compose_e3 and "sme3_net" in compose_e3
    assert "127.0.0.1:7000:5000" in compose_e3 and "LOG_DIR=/srv/sme3/logs" in compose_e3
    assert "POSTGRES_DB=sme3" in compose_e3
    assert "sentinelmesh-webapp" not in compose_e3 and "smx-webapp" not in compose_e3
    bind_lines = [ln.strip() for ln in compose_e3.splitlines() if ln.strip().startswith("- ./")]
    assert len(bind_lines) == 5
    assert all(ln.endswith(":ro,Z") for ln in bind_lines), bind_lines
    assert "log_data:/srv/sme3/logs\n" in compose_e3
    assert "db_data:/var/lib/postgresql/data\n" in compose_e3
    assert "grafana_data:/var/lib/grafana\n" in compose_e3

    debug_e3 = (tmp_path / "docker-compose.debug.yml").read_text(encoding="utf-8")
    assert "sme3-debug" in debug_e3 and "sme3_net" in debug_e3
    assert "docker.io/library/alpine@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1" in debug_e3

    env_e3 = _run_bash_with_retry(
        bash_bin, '. linux_run/lab_env.sh && printf "%s|%s\\n" "$CONTAINER_ENGINE" "${DOCKER_HOST:-}"',
        env=clean_env, cwd=tmp_path,
    )
    assert env_e3.returncode == 0
    assert env_e3.stdout.strip() == "podman|unix:///run/podman/podman.sock"

    # E3 -> E2 matches direct E1 -> E2 byte-for-byte
    res_e2 = _run_bash_with_retry(bash_bin, "umask 077 && bash linux_run/set_env.sh E2", env=clean_env, cwd=tmp_path)
    assert res_e2.returncode == 0, res_e2.stderr
    for rel, expected in e2_snapshot.items():
        assert (tmp_path / rel).read_bytes() == expected, f"E3->E2 mismatch in {rel}"
    env_e2 = _run_bash_with_retry(
        bash_bin, '. linux_run/lab_env.sh && printf "%s|%s\\n" "$CONTAINER_ENGINE" "${DOCKER_HOST:-}"',
        env=clean_env, cwd=tmp_path,
    )
    assert env_e2.stdout.strip() == "docker|"

    # E2 -> E1 matches original E1 byte-for-byte and keeps permissions
    res_e1 = _run_bash_with_retry(bash_bin, "umask 077 && bash linux_run/set_env.sh E1", env=clean_env, cwd=tmp_path)
    assert res_e1.returncode == 0, res_e1.stderr
    for rel, orig in e1_snapshot.items():
        assert (tmp_path / rel).read_bytes() == orig, f"E2->E1 mismatch in {rel}"
    if os.name != "nt":
        assert ((tmp_path / "linux_run/preflight.sh").stat().st_mode & 0o777) == 0o755
        assert ((tmp_path / "services/database/init.sql").stat().st_mode & stat.S_IROTH) != 0


def test_a3a_inspect_falco_container_plugin_and_manifest_podman_fields(tmp_path, monkeypatch):
    """Container plugin config parser + write_run_manifest Podman/SELinux/engine fields."""
    from linux_run.lab_env import PODMAN_DOCKER_HOST, inspect_falco_container_plugin

    cfg = tmp_path / "falco"
    dropin = cfg / "config.d"
    dropin.mkdir(parents=True)

    assert inspect_falco_container_plugin(cfg)["found_config"] is False

    (cfg / "falco.yaml").write_text(
        "load_plugins: []\nplugins:\n  - name: container\n    library_path: libcontainer.so\n    init_config:\n      label_max_len: 100\n",
        encoding="utf-8",
    )
    (dropin / "falco.container_plugin.yaml").write_text("load_plugins: [container]\n", encoding="utf-8")
    default_res = inspect_falco_container_plugin(cfg)
    assert default_res["loaded"] is True
    assert default_res["podman_enabled"] is True
    assert default_res["podman_socket_match"] is True
    assert default_res["source_mode"] == "default"

    (dropin / "zz_override.yaml").write_text(
        "plugins:\n  - name: container\n    library_path: libcontainer.so\n    init_config:\n      engines:\n        podman:\n          enabled: false\n          sockets: [/run/podman/podman.sock]\n",
        encoding="utf-8",
    )
    disabled_res = inspect_falco_container_plugin(cfg)
    assert disabled_res["podman_enabled"] is False
    assert disabled_res["podman_socket_match"] is False

    (dropin / "zz_override.yaml").write_text(
        "plugins:\n  - name: container\n    library_path: libcontainer.so\n    init_config:\n      engines:\n        podman:\n          enabled: true\n          sockets: [/run/other/podman.sock]\n",
        encoding="utf-8",
    )
    wrong_sock = inspect_falco_container_plugin(cfg)
    assert wrong_sock["podman_enabled"] is True
    assert wrong_sock["podman_socket_match"] is False

    (dropin / "zz_override.yaml").write_text(
        "plugins:\n  - name: container\n    library_path: libcontainer.so\n    init_config:\n      engines:\n        podman:\n          enabled: true\n          sockets: [/run/podman/podman.sock]\n        docker:\n          enabled: false\n",
        encoding="utf-8",
    )
    explicit_ok = inspect_falco_container_plugin(cfg)
    assert explicit_ok["podman_enabled"] is True
    assert explicit_ok["podman_socket_match"] is True
    assert explicit_ok["engines"] == ["podman"]

    repo_root = Path(__file__).resolve().parents[1]
    e3_env_path = repo_root / "env" / "E3.env"
    seen_docker_hosts = []

    def fake_run(cmd, capture_output=True, text=True, timeout=15):
        seen_docker_hosts.append((cmd[:2], os.environ.get("DOCKER_HOST")))
        if cmd == ["docker", "--version"]:
            return type("Res", (), {"returncode": 0, "stdout": "Docker version 27.5.1\n"})()
        if cmd == ["podman", "--version"]:
            return type("Res", (), {"returncode": 0, "stdout": "podman version 5.4.0\n"})()
        if cmd == ["falco", "--version"]:
            return type("Res", (), {"returncode": 0, "stdout": "Falco version: 0.45.0\n"})()
        if cmd == ["falco", "--list-plugins"]:
            return type("Res", (), {"returncode": 0, "stdout": "Plugins Loaded: 1\nName: container\n"})()
        if cmd == ["getenforce"]:
            return type("Res", (), {"returncode": 0, "stdout": "Enforcing\n"})()
        if cmd[:2] == ["docker", "ps"]:
            return type("Res", (), {"returncode": 0, "stdout": ""})()
        return type("Res", (), {"returncode": 1, "stdout": ""})()

    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setattr(harness, "_FALCO_CONFIG_DIR", cfg)
    monkeypatch.setattr(harness.subprocess, "run", fake_run)

    manifest = harness.write_run_manifest(tmp_path, env_file=e3_env_path)
    text = manifest.read_text(encoding="utf-8")
    assert "env_id: E3" in text
    assert "podman_version: podman version 5.4.0" in text
    assert "selinux_mode: Enforcing" in text
    assert "falco_plugin_engines: container(" in text
    assert "cli_loaded=[container]" in text
    assert "CONTAINER_ENGINE=podman" in text
    assert f"DOCKER_HOST={PODMAN_DOCKER_HOST}" in text
    assert any(d == PODMAN_DOCKER_HOST for _, d in seen_docker_hosts)
    assert "DOCKER_HOST" not in os.environ


def test_a3a_preflight_podman_and_s5_compat(tmp_path):
    """Verify preflight network-inspect/helper-digest fallback and S5 compat under E3."""
    bash_bin = _find_working_bash()
    if bash_bin is None:
        pytest.skip("No working bash executable available")

    repo_root = Path(__file__).resolve().parents[1]
    preflight_text = (repo_root / "linux_run" / "preflight.sh").read_text(encoding="utf-8")
    s5_script = (repo_root / "attack_scripts" / "scenario5_db_connection.sh").as_posix()

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    log_calls = tmp_path / "docker_s5.log"
    fake_docker = fake_bin / "docker"
    fake_docker.write_text(
        '#!/usr/bin/env bash\n'
        f'printf "%s\\n" "$*" >> "{log_calls.as_posix()}"\n'
        'if [ "$1" = "version" ]; then\n'
        '  if [ "${BAD_SERVER:-0}" = "1" ]; then printf "Server: Docker Engine\\n"; exit 0; fi\n'
        '  printf "Client: Docker Engine\\nServer: Podman Engine\\n Version: 5.4.0\\n"; exit 0\n'
        'fi\n'
        'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then exit 0; fi\n'
        'if [ "$1" = "network" ] && [ "$2" = "ls" ]; then printf "sme3_net\\n"; exit 0; fi\n'
        'if [ "$1" = "network" ] && [ "$2" = "inspect" ]; then\n'
        '  case "$*" in *IPAM.Config*) exit 0;; *Subnets*) printf "172.30.0.0/16 \\n"; exit 0;; esac\n'
        '  exit 0\n'
        'fi\n'
        'if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then\n'
        '  case "$3" in\n'
        '    docker.io/library/*@sha256:*) exit 0;;\n'
        '    *) exit 1;;\n'
        '  esac\n'
        'fi\n'
        'if [ "$1" = "run" ]; then exit 0; fi\n'
        'exit 0\n',
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    (fake_bin / "podman").write_text("#!/usr/bin/env bash\necho podman version 5.4.0\n", encoding="utf-8")
    (fake_bin / "podman").chmod(0o755)
    (fake_bin / "falco").write_text("#!/usr/bin/env bash\necho 'Name: container'\n", encoding="utf-8")
    (fake_bin / "falco").chmod(0o755)
    (fake_bin / "getenforce").write_text("#!/usr/bin/env bash\necho Enforcing\n", encoding="utf-8")
    (fake_bin / "getenforce").chmod(0o755)

    falco_cfg = tmp_path / "etc_falco"
    (falco_cfg / "config.d").mkdir(parents=True)
    (falco_cfg / "falco.yaml").write_text(
        "load_plugins: []\nplugins:\n  - name: container\n    library_path: libcontainer.so\n",
        encoding="utf-8",
    )
    (falco_cfg / "config.d" / "falco.container_plugin.yaml").write_text(
        "load_plugins: [container]\n",
        encoding="utf-8",
    )

    sep = ";" if os.name == "nt" else ":"
    env = {
        **os.environ,
        "PATH": f"{fake_bin}{sep}{os.environ['PATH']}",
        "SM_ENV_FILE": str(repo_root / "env" / "E3.env"),
        "FALCO_CONFIG_DIR": str(falco_cfg),
    }

    # S5 uses network name sme3_net and resolves Podman docker.io/library/postgres@sha256:... image
    s5_res = _run_bash_with_retry(bash_bin, f'bash "{s5_script}"', env=env, cwd=repo_root)
    assert s5_res.returncode == 0, s5_res.stderr
    s5_calls = log_calls.read_text(encoding="utf-8")
    assert "--network sme3_net docker.io/library/postgres@sha256:23799e521dee9265a8b388ecf3bc0f1eaa34b95be67f5a76af4f8f6adb44c720" in s5_calls

    # Preflight Section 8 accepts docker.io/library/<repo>@sha256:... under CONTAINER_ENGINE=podman
    section8 = (
        "CONTAINER_ENGINE=podman\nFAIL=0\n"
        'ok() { echo "OK $*"; }\nbad() { echo "FAIL $*"; FAIL=1; }\n'
        + preflight_text.split('echo "== 8. Attack helper images"', 1)[1].split("echo\n[ $FAIL", 1)[0]
        + "\nexit $FAIL\n"
    )
    sec8_res = _run_bash_with_retry(bash_bin, section8, env=env, cwd=repo_root)
    assert sec8_res.returncode == 0, sec8_res.stdout

    # Preflight network inspect falls back cleanly to .Subnets under podman
    net_snippet = (
        "CONTAINER_ENGINE=podman\nFAIL=0\n"
        'ok() { echo "OK $*"; }\nbad() { echo "FAIL $*"; FAIL=1; }\n'
        + 'SUBNET="$(docker network inspect sentinelmesh_net'
        + preflight_text.split('SUBNET="$(docker network inspect sentinelmesh_net', 1)[1].split("echo \"== 4.", 1)[0]
        + "\nexit $FAIL\n"
    )
    net_res = _run_bash_with_retry(bash_bin, net_snippet, env=env, cwd=repo_root)
    assert net_res.returncode == 0 and "OK network subnet 172.30.0.0/16" in net_res.stdout

    # Preflight fails when Falco container plugin disables podman engine
    (falco_cfg / "config.d" / "falco.container_plugin.yaml").write_text(
        "load_plugins: [container]\nplugins:\n  - name: container\n    library_path: libcontainer.so\n"
        "    init_config:\n      engines:\n        podman:\n          enabled: false\n",
        encoding="utf-8",
    )
    plugin_fail = _run_bash_with_retry(
        bash_bin,
        f'ROOT="{repo_root.as_posix()}"\nPODMAN_SOCK=/run/podman/podman.sock\n'
        'PLUGIN_ENGINE_INFO="$(PYTHONPATH="$ROOT" python3 -c \'import json,os; from linux_run.lab_env import inspect_falco_container_plugin; print(json.dumps(inspect_falco_container_plugin()))\')"\n'
        'printf "%s" "$PLUGIN_ENGINE_INFO" | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get(\'podman_enabled\') and d.get(\'podman_socket_match\') else 1)"',
        env=env,
        cwd=repo_root,
    )
    assert plugin_fail.returncode != 0


def test_f22_check_run_reports_infrastructure_and_ignores_s8_noise(tmp_path, capsys):
    """F22: check_run prints infrastructure counts per rule and ignores them in S8 noise checks."""
    import sys
    from linux_run import check_run

    run_dir = tmp_path / "20261201T000000Z"
    run_dir.mkdir()

    # Build a clean attack run containing both infrastructure and real S8 alerts
    s8_infra = {
        "source": "falco",
        "scenario": "S8",
        "title": "SentinelMesh Unexpected Outbound Connection",
        "timestamp": "2026-12-01T00:05:10Z",
        "attribution": "infrastructure",
        "attributed_scenario": "unattributed",
        "designated_rule": False,
        "false_positive": False,
        "infrastructure_clause": "gateway_dns",
        "rule_technique": "T1041",
        "event": {
            "container.name": "sme3-webapp",
            "proc.name": "python",
            "fd.sip": "172.19.0.1",
            "fd.sport": 53,
        },
    }
    crun_infra = {
        "source": "falco",
        "scenario": "",
        "title": "Change thread namespace",
        "timestamp": "2026-12-01T00:05:11Z",
        "attribution": "infrastructure",
        "attributed_scenario": "unattributed",
        "designated_rule": False,
        "false_positive": False,
        "infrastructure_clause": "runtime_process",
        "rule_technique": "T1611",
        "event": {
            "container.name": "host",
            "proc.name": "crun",
        },
    }
    s8_real_1 = {
        "source": "falco",
        "scenario": "S8",
        "title": "SentinelMesh Unexpected Outbound Connection",
        "timestamp": "2026-12-01T00:05:20Z",
        "attribution": "attack",
        "attributed_scenario": "S8",
        "designated_rule": True,
        "false_positive": False,
        "event": {
            "container.name": "sme3-webapp",
            "proc.name": "curl",
            "fd.sip": "93.184.216.34",
            "fd.sport": 80,
        },
    }
    s8_real_2 = {
        **s8_real_1,
        "timestamp": "2026-12-01T00:10:50Z",
    }
    chain_alerts = [
        {"scenario": "S1", "timestamp": "2026-12-01T00:10:10Z", "attribution": "attack", "attributed_scenario": "S1", "designated_rule": True},
        {"scenario": "S3", "timestamp": "2026-12-01T00:10:20Z", "attribution": "attack", "attributed_scenario": "S3", "designated_rule": True},
        {"scenario": "S4", "timestamp": "2026-12-01T00:10:30Z", "attribution": "attack", "attributed_scenario": "S4", "designated_rule": True},
        {"scenario": "S9", "timestamp": "2026-12-01T00:10:40Z", "attribution": "attack", "attributed_scenario": "S9", "designated_rule": True},
    ]
    all_alerts = [s8_infra, crun_infra, s8_real_1, s8_real_2, *chain_alerts]
    (run_dir / "alerts.jsonl").write_text(
        "\n".join(json.dumps(a) for a in all_alerts) + "\n", encoding="utf-8"
    )
    (run_dir / "alerts_attributed.jsonl").write_text(
        "\n".join(json.dumps(a) for a in all_alerts) + "\n", encoding="utf-8"
    )
    res = {
        "benign_only": False,
        "single_scenario_pass_count": 5,
        "single_scenario_total": 5,
        "s10_chain_all_stages_fired": True,
        "attribution_summary": {
            "by_attribution": {
                "attack": 6,
                "attack_collateral": 0,
                "ambiguous": 0,
                "benign": 0,
                "setup": 0,
                "infrastructure": 2,
                "unattributed": 0,
            }
        },
        "results": {
            sid: {"fired": True, "matches_expectation": True, "match_count": 1}
            for sid in ("S1", "S3", "S4", "S8", "S9")
        },
    }
    (run_dir / "baseline1_results.json").write_text(json.dumps(res), encoding="utf-8")

    old_argv = sys.argv
    try:
        sys.argv = ["check_run.py", str(run_dir)]
        check_run.main()
    finally:
        sys.argv = old_argv

    out = capsys.readouterr().out
    assert "Infrastructure alerts (2):" in out
    assert "Change thread namespace (clause=runtime_process, rule_technique=T1611)" in out
    assert "SentinelMesh Unexpected Outbound Connection (clause=gateway_dns, rule_technique=T1041)" in out
    assert "2 S8 alert(s) with a real external destination" in out
    assert "S8 noise:" not in out
    assert "CLEAN:" in out

    # Benign-only run with only infrastructure S8 alerts must not emit S8 noise warning
    ben_dir = tmp_path / "20261201T000100Z"
    ben_dir.mkdir()
    (ben_dir / "alerts.jsonl").write_text(json.dumps(s8_infra) + "\n", encoding="utf-8")
    (ben_dir / "alerts_attributed.jsonl").write_text(json.dumps(s8_infra) + "\n", encoding="utf-8")
    ben_res = {
        "benign_only": True,
        "single_scenario_pass_count": 0,
        "single_scenario_total": 0,
        "s10_chain_all_stages_fired": False,
        "attribution_summary": {
            "by_attribution": {
                "attack": 0,
                "attack_collateral": 0,
                "ambiguous": 0,
                "benign": 0,
                "setup": 0,
                "infrastructure": 1,
                "unattributed": 0,
            }
        },
        "results": {},
    }
    (ben_dir / "baseline1_results.json").write_text(json.dumps(ben_res), encoding="utf-8")

    old_argv = sys.argv
    try:
        sys.argv = ["check_run.py", str(ben_dir)]
        check_run.main()
    finally:
        sys.argv = old_argv

    ben_out = capsys.readouterr().out
    assert "Infrastructure alerts (1):" in ben_out
    assert "S8 noise:" not in ben_out
    assert "S8 'fired' but NO alert records an external destination" not in ben_out
    assert "CLEAN:" in ben_out


def test_f22b_check_run_benign_only_excludes_infrastructure_from_s8_count(tmp_path, capsys):
    """F22b: benign-only per-scenario counts exclude 'infrastructure' so S8 gateway DNS does not trigger S8 noisy."""
    import sys
    from linux_run import check_run

    run_dir = tmp_path / "20261201T020000Z"
    run_dir.mkdir()

    # > 12 (EXPECT["S8"] * 2) infrastructure S8 alerts to test noise threshold filtering
    s8_infra_list = [
        {
            "source": "falco",
            "scenario": "S8",
            "title": "SentinelMesh Unexpected Outbound Connection",
            "timestamp": f"2026-12-01T02:00:{i:02d}Z",
            "attribution": "infrastructure",
            "attributed_scenario": "unattributed",
            "designated_rule": False,
            "false_positive": False,
            "infrastructure_clause": "gateway_dns",
            "rule_technique": "T1041",
            "event": {
                "container.name": "sme3-webapp",
                "proc.name": "python",
                "fd.sip": "172.30.0.1",
                "fd.sport": 53,
            },
        }
        for i in range(15)
    ]
    (run_dir / "alerts.jsonl").write_text(
        "\n".join(json.dumps(a) for a in s8_infra_list) + "\n", encoding="utf-8"
    )
    (run_dir / "alerts_attributed.jsonl").write_text(
        "\n".join(json.dumps(a) for a in s8_infra_list) + "\n", encoding="utf-8"
    )
    res = {
        "benign_only": True,
        "single_scenario_pass_count": 0,
        "single_scenario_total": 0,
        "s10_chain_all_stages_fired": None,
        "attribution_summary": {
            "by_attribution": {
                "attack": 0,
                "attack_collateral": 0,
                "ambiguous": 0,
                "benign": 0,
                "setup": 0,
                "infrastructure": 15,
                "unattributed": 0,
            }
        },
        "results": {},
    }
    (run_dir / "baseline1_results.json").write_text(json.dumps(res), encoding="utf-8")

    old_argv = sys.argv
    try:
        sys.argv = ["check_run.py", str(run_dir)]
        check_run.main()
    finally:
        sys.argv = old_argv

    out = capsys.readouterr().out
    s8_line = next(line for line in out.splitlines() if line.strip().startswith("S8 "))
    assert "alerts=0" in s8_line
    assert "S8 noisy" not in out
    assert "Infrastructure alerts (15):" in out
    assert "CLEAN:" in out

    # Non-infrastructure S8 benign alerts still trigger the S8 noisy warning
    s8_benign_list = [
        {
            **s8_infra_list[0],
            "timestamp": f"2026-12-01T02:01:{i:02d}Z",
            "attribution": "benign",
            "false_positive": True,
            "event": {
                "container.name": "sme3-webapp",
                "proc.name": "curl",
                "fd.sip": "93.184.216.34",
                "fd.sport": 80,
            },
        }
        for i in range(15)
    ]
    combined = s8_infra_list + s8_benign_list
    (run_dir / "alerts.jsonl").write_text(
        "\n".join(json.dumps(a) for a in combined) + "\n", encoding="utf-8"
    )
    (run_dir / "alerts_attributed.jsonl").write_text(
        "\n".join(json.dumps(a) for a in combined) + "\n", encoding="utf-8"
    )
    res["attribution_summary"]["by_attribution"]["benign"] = 15
    (run_dir / "baseline1_results.json").write_text(json.dumps(res), encoding="utf-8")

    with pytest.raises(SystemExit) as exc:
        old_argv = sys.argv
        try:
            sys.argv = ["check_run.py", str(run_dir)]
            check_run.main()
        finally:
            sys.argv = old_argv

    assert exc.value.code == 2
    noisy_out = capsys.readouterr().out
    s8_noisy_line = next(line for line in noisy_out.splitlines() if line.strip().startswith("S8 "))
    assert "alerts=15" in s8_noisy_line
    assert "S8 noisy (15 vs ~6)" in noisy_out


def test_f23_reattribute_dry_run_leaves_files_untouched_and_reports_changes(tmp_path, capsys):
    """F23: eval/reattribute.py --dry-run prints diff and designated changes without modifying files."""
    from eval import reattribute

    run_dir = tmp_path / "20261201T010000Z"
    run_dir.mkdir()
    (run_dir / "run_manifest.txt").write_text(
        "container_prefix: sme3\nsubnet: 172.19.0.0/16\n",
        encoding="utf-8",
    )
    windows = {
        "S8": {"start": "2026-12-01T01:05:00Z", "end": "2026-12-01T01:05:30Z"},
    }
    (run_dir / "scenario_windows.json").write_text(json.dumps(windows), encoding="utf-8")
    (run_dir / "benign_actions.jsonl").write_text("", encoding="utf-8")

    alerts = [
        {
            "source": "falco",
            "scenario": "S8",
            "severity": "CRITICAL",
            "title": "SentinelMesh Unexpected Outbound Connection",
            "timestamp": "2026-12-01T01:05:10Z",
            "service": "webapp",
            "falco_tags": ["sentinelmesh", "s8-postexploit", "exfiltration", "network"],
            "event": {
                "container.name": "sme3-webapp",
                "proc.name": "python",
                "fd.sip": "172.19.0.1",
                "fd.sport": 53,
            },
        },
        {
            "source": "falco",
            "scenario": "S8",
            "severity": "CRITICAL",
            "title": "SentinelMesh Unexpected Outbound Connection",
            "timestamp": "2026-12-01T01:05:15Z",
            "service": "webapp",
            "falco_tags": ["sentinelmesh", "s8-postexploit", "exfiltration", "network"],
            "event": {
                "container.name": "sme3-webapp",
                "proc.name": "curl",
                "fd.sip": "93.184.216.34",
                "fd.sport": 80,
            },
        },
        {
            "source": "falco",
            "scenario": "",
            "severity": "NOTICE",
            "title": "Change thread namespace",
            "timestamp": "2026-12-01T01:05:20Z",
            "service": "unknown",
            "falco_tags": ["container", "T1611"],
            "event": {"container.name": "host", "proc.name": "crun"},
        },
    ]
    (run_dir / "alerts.jsonl").write_text(
        "\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8"
    )

    old_att_records = [
        dict(alerts[0], attribution="attack", attributed_scenario="S8", designated_rule=True),
        dict(alerts[1], attribution="attack", attributed_scenario="S8", designated_rule=True),
        dict(alerts[2], attribution="unattributed", attributed_scenario="unattributed", designated_rule=False),
    ]
    old_att_text = "\n".join(json.dumps(a) for a in old_att_records) + "\n"
    old_res_text = json.dumps({"include_stock_falco": True, "benign_only": False, "results": {}})
    old_rep_text = "unchanged report\n"
    (run_dir / "alerts_attributed.jsonl").write_text(old_att_text, encoding="utf-8")
    (run_dir / "baseline1_results.json").write_text(old_res_text, encoding="utf-8")
    (run_dir / "run_report.txt").write_text(old_rep_text, encoding="utf-8")

    rc = reattribute.main(["--dry-run", str(run_dir)])
    assert rc == 0

    # Nothing modified, no *.prev created
    assert (run_dir / "alerts_attributed.jsonl").read_text(encoding="utf-8") == old_att_text
    assert (run_dir / "baseline1_results.json").read_text(encoding="utf-8") == old_res_text
    assert (run_dir / "run_report.txt").read_text(encoding="utf-8") == old_rep_text
    assert not (run_dir / "alerts_attributed.jsonl.prev").exists()
    assert not (run_dir / "baseline1_results.json.prev").exists()
    assert not (run_dir / "run_report.txt.prev").exists()

    printed = capsys.readouterr().out
    assert "[reattribute --dry-run]" in printed
    assert "infrastructure" in printed
    assert "designated-rule label changes:" in printed
    assert "S8     attack -> infrastructure: 1" in printed
