"""P3/P4 input alert row builder and Track A / Track B query constructor (no metrics).

Loads the 18 committed attack captures via `analysis_env2.dataset.load_dataset`, builds
PRIMARY (`attribution == 'attack'` and `designated_rule is True`) and SECONDARY (all
`attribution == 'attack'`) rows, verifies frozen query builder input shapes, builds Track A
queries (`raw`, `title_raw`, `rewrite`) via `eval.alert_query.build_query`, and audits Track B
queries (`independent_alert`, `build_independent_query`, `assert_alert_clean`,
`assert_query_clean`).

Note on frozen `eval/alert_query.py`:
  `eval.alert_query.falco_output_templates()` only reads `detection/falco-rules/*.yaml`,
  omitting `detection/falco-stock/*.yaml`. To avoid modifying the frozen `eval/alert_query.py`
  file while allowing Track A queries to render for all deployed stock Falco rules, this
  module injects `detection/falco-stock/*.yaml` output templates into the in-memory dict
  returned by `falco_output_templates()` and flags every affected row cleanly.
"""

from __future__ import annotations

import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.alert_query import QUERY_FORMS, build_query, falco_output_templates  # noqa: E402
from sentinelmesh_x.track_b import (  # noqa: E402
    assert_alert_clean,
    assert_query_clean,
    build_independent_query,
    forbidden_phrases,
    independent_alert,
)

from analysis_env2.dataset import LoadedDataset, LoadedRun, load_dataset

ENVS: Tuple[str, ...] = ("E1", "E2", "E3")
FALCO_LAB_DIR = REPO_ROOT / "detection" / "falco-rules"
FALCO_STOCK_DIR = REPO_ROOT / "detection" / "falco-stock"

_TECH_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_INDEXED_PCT_NA_RE = re.compile(r"<NA>\[\d+\]")


def load_deployed_falco_catalog(
    lab_dir: Path = FALCO_LAB_DIR,
    stock_dir: Path = FALCO_STOCK_DIR,
) -> Dict[str, Any]:
    """Load rule names and output templates from all deployed lab and stock YAML files."""
    lab_templates: Dict[str, str] = {}
    stock_templates: Dict[str, str] = {}
    all_titles: List[str] = []

    for directory, bucket in ((lab_dir, lab_templates), (stock_dir, stock_templates)):
        for path in sorted(Path(directory).glob("*.yaml")):
            items = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace")) or []
            for item in items:
                if not isinstance(item, dict) or "rule" not in item:
                    continue
                rname = str(item["rule"])
                all_titles.append(rname)
                if "output" in item and item["output"] is not None:
                    bucket[rname] = " ".join(str(item["output"]).split())

    return {
        "lab_templates": lab_templates,
        "stock_templates": stock_templates,
        "all_titles": sorted(set(all_titles)),
        "all_templates": list(lab_templates.values()) + list(stock_templates.values()),
    }


def ensure_stock_templates_loaded(stock_dir: Path = FALCO_STOCK_DIR) -> Dict[str, str]:
    """Populate `eval.alert_query.falco_output_templates()` in memory with stock templates.

    Returns the stock templates dict. Keeps `eval/alert_query.py` completely unmodified on disk.
    """
    catalog = load_deployed_falco_catalog(stock_dir=stock_dir)
    cache = falco_output_templates()
    cache.update(catalog["stock_templates"])
    return catalog["stock_templates"]


def build_all_deployed_forbidden_phrases(
    ground_truth: Mapping[str, Any],
    lab_dir: Path = FALCO_LAB_DIR,
    stock_dir: Path = FALCO_STOCK_DIR,
) -> List[str]:
    """Build Track B forbidden phrases from all deployed rules (Falco lab + stock + lab log-tail)."""
    catalog = load_deployed_falco_catalog(lab_dir=lab_dir, stock_dir=stock_dir)
    titles = list(catalog["all_titles"])

    # Include deployed log-tail / Grafana rule titles from ground_truth + Grafana anonymous title.
    for scen in ground_truth.get("scenarios", {}).values():
        det = scen.get("detection") or {}
        for key in ("rule_name", "expected_title"):
            val = det.get(key)
            if val:
                titles.append(str(val))
    titles.append("Grafana Anonymous Dashboard Access")

    return forbidden_phrases(sorted(set(titles)), catalog["all_templates"])


def resolve_truth_technique(
    alert: Mapping[str, Any],
    scenario: str,
    scenarios_gt: Mapping[str, Any],
) -> Tuple[str, str]:
    """Resolve truth technique for a captured alert.

    - For single scenarios (`S1..S9, S11..S29`): uses `ground_truth_technique` from
      `alerts_attributed.jsonl` (asserted to equal `eval/ground_truth.json[scenario]`).
    - For `S10` chain alerts: `ground_truth_technique` is the composite string
      `"N/A — composite of ..."`, so the stage technique is taken from `rule_technique`
      as recorded in `alerts_attributed.jsonl` (cross-checked against `component_scenario`).
    """
    recorded_gt = str(alert.get("ground_truth_technique") or "").strip()
    if scenario == "S10":
        stage_tech = str(alert.get("rule_technique") or "").strip()
        comp_scen = str(alert.get("component_scenario") or "").strip()
        if not _TECH_ID_RE.fullmatch(stage_tech):
            raise ValueError(
                f"S10 alert missing valid recorded stage technique in rule_technique: {stage_tech!r}"
            )
        if comp_scen and comp_scen in scenarios_gt:
            expected_stage = scenarios_gt[comp_scen]["technique_id"]
            if stage_tech != expected_stage:
                raise ValueError(
                    f"S10 stage {comp_scen} technique mismatch: rule_technique={stage_tech!r} "
                    f"!= ground_truth={expected_stage!r}"
                )
        return stage_tech, "S10_recorded_stage_rule_technique"

    if not _TECH_ID_RE.fullmatch(recorded_gt):
        raise ValueError(
            f"{scenario}: ground_truth_technique={recorded_gt!r} is not a valid ATT&CK ID"
        )
    if scenario in scenarios_gt:
        expected_gt = scenarios_gt[scenario]["technique_id"]
        if recorded_gt != expected_gt:
            raise ValueError(
                f"{scenario}: recorded ground_truth_technique={recorded_gt!r} != {expected_gt!r}"
            )
    return recorded_gt, "ground_truth_technique"


def check_frozen_alert_shape(alert: Mapping[str, Any]) -> List[str]:
    """Validate that an alert record has the shape expected by frozen Track A & Track B builders."""
    issues: List[str] = []
    source = alert.get("source")
    if source not in ("falco", "log-tail"):
        issues.append(f"unexpected source={source!r}")
    title = str(alert.get("title") or "").strip()
    if not title:
        issues.append("missing or empty title")
    event = alert.get("event")
    if not isinstance(event, dict) or not event:
        issues.append("missing or non-dict/empty event")
    elif source != "falco" and "raw_log_line" not in event:
        # Check non-metadata fields exist for _render_log_tail.
        body_keys = [k for k in event if k not in ("timestamp", "service", "event_type")]
        if not body_keys and not event.get("event_type"):
            issues.append("log-tail event lacks fields and event_type")
    return issues


def _build_sorted_scenarios(ground_truth: Mapping[str, Any]) -> List[str]:
    return sorted(ground_truth["scenarios"].keys(), key=lambda s: int(s[1:]))


def build_p3_rows(
    dataset: Optional[LoadedDataset] = None,
    *,
    inject_stock_templates: bool = True,
) -> Dict[str, Any]:
    """Build PRIMARY and SECONDARY P3/P4 input rows from the 18 attack captures."""
    if dataset is None:
        dataset = load_dataset(verify_checksums=True)

    stock_templates = (
        ensure_stock_templates_loaded()
        if inject_stock_templates
        else load_deployed_falco_catalog()["stock_templates"]
    )
    phrases = build_all_deployed_forbidden_phrases(dataset.ground_truth)
    scenarios_gt = dataset.ground_truth["scenarios"]
    all_sids = _build_sorted_scenarios(dataset.ground_truth)

    attack_runs: List[LoadedRun] = [r for r in dataset.runs if r.run_type == "attack"]
    primary_rows: List[Dict[str, Any]] = []
    secondary_rows: List[Dict[str, Any]] = []

    excluded_by_env: Dict[str, Counter[str]] = {e: Counter() for e in ENVS}
    excluded_total_by_reason: Counter[str] = Counter()
    shape_failures: List[Dict[str, Any]] = []
    track_b_failures: List[Dict[str, Any]] = []
    track_a_errors: List[Dict[str, Any]] = []
    query_flag_counts: Counter[str] = Counter()
    normalizer_mismatch_examples: List[Dict[str, Any]] = []
    aname_na_examples: List[Dict[str, Any]] = []
    stock_injected_rule_counts: Counter[str] = Counter()

    for run in attack_runs:
        for idx, alert in enumerate(run.alerts):
            attr = str(alert.get("attribution") or "unattributed")
            if attr != "attack":
                excluded_by_env[run.env][attr] += 1
                excluded_total_by_reason[attr] += 1
                continue

            scenario = str(alert.get("attributed_scenario") or "")
            designated = bool(alert.get("designated_rule") is True)
            title = str(alert.get("title") or "")
            row_id = f"{run.run_id}:{idx}"

            shape_issues = check_frozen_alert_shape(alert)
            if shape_issues:
                shape_failures.append(
                    {"row_id": row_id, "scenario": scenario, "title": title, "issues": shape_issues}
                )

            truth, truth_source = resolve_truth_technique(alert, scenario, scenarios_gt)
            flags: List[str] = []

            if alert.get("source") == "falco" and title in stock_templates:
                flags.append("stock_template_injected_in_memory")
                stock_injected_rule_counts[title] += 1

            queries: Dict[str, Optional[str]] = {}
            for form in QUERY_FORMS:
                try:
                    queries[form] = build_query(alert, form)
                except Exception as exc:
                    queries[form] = None
                    flags.append(f"track_a_error:{form}:{type(exc).__name__}")
                    if len(track_a_errors) < 25:
                        track_a_errors.append(
                            {
                                "row_id": row_id,
                                "scenario": scenario,
                                "title": title,
                                "form": form,
                                "error": f"{type(exc).__name__}: {exc}",
                            }
                        )

            raw_q = queries.get("raw") or ""
            rw_q = queries.get("rewrite") or ""
            if _INDEXED_PCT_NA_RE.search(raw_q):
                flags.append("indexed_field_rendered_with_bracket_suffix")
                if len(aname_na_examples) < 10:
                    aname_na_examples.append(
                        {"row_id": row_id, "scenario": scenario, "title": title, "raw": raw_q[:160]}
                    )
            if (
                raw_q
                and rw_q
                and rw_q != raw_q
                and not (scenario.startswith("S") and scenario[1:].isdigit() and int(scenario[1:]) <= 10 and designated)
            ):
                flags.append("normalizer_rewrote_non_s1_s10_alert")
                if len(normalizer_mismatch_examples) < 15:
                    normalizer_mismatch_examples.append(
                        {
                            "row_id": row_id,
                            "scenario": scenario,
                            "designated_rule": designated,
                            "truth": truth,
                            "title": title,
                            "rewrite_preview": rw_q[:140],
                        }
                    )

            alert_b = independent_alert(alert)
            query_b = build_independent_query(alert)
            tb_leaks: List[str] = []
            try:
                assert_alert_clean(alert_b)
            except Exception as exc:
                tb_leaks.append(f"alert:{exc}")
            try:
                assert_query_clean(query_b, phrases)
            except Exception as exc:
                tb_leaks.append(f"query:{exc}")

            tb_clean = len(tb_leaks) == 0
            if not tb_clean:
                flags.append("track_b_leakage_flagged")
                track_b_failures.append(
                    {
                        "row_id": row_id,
                        "env": run.env,
                        "capture": run.run_id,
                        "scenario": scenario,
                        "designated_rule": designated,
                        "title": title,
                        "leaks": tb_leaks,
                        "query_b_preview": query_b[:200],
                    }
                )

            for fl in flags:
                query_flag_counts[fl] += 1

            row = {
                "row_id": row_id,
                "env": run.env,
                "capture": run.run_id,
                "subnet": run.subnet,
                "scenario": scenario,
                "component_scenario": alert.get("component_scenario"),
                "truth": truth,
                "truth_source": truth_source,
                "ground_truth_technique_recorded": alert.get("ground_truth_technique"),
                "rule_technique": alert.get("rule_technique"),
                "designated_rule": designated,
                "source": alert.get("source"),
                "title": title,
                "alert": alert,
                "queries": queries,
                "track_b_alert": alert_b,
                "track_b_query": query_b,
                "track_b_clean": tb_clean,
                "track_b_leaks": tb_leaks,
                "query_flags": flags,
            }
            secondary_rows.append(row)
            if designated:
                primary_rows.append(row)

    # Counts per env x scenario for PRIMARY and SECONDARY.
    def _counts_table(rows: List[Mapping[str, Any]]) -> Dict[str, Any]:
        by_scen: Dict[str, Dict[str, int]] = {}
        for sid in all_sids:
            by_scen[sid] = {
                env: sum(1 for r in rows if r["scenario"] == sid and r["env"] == env)
                for env in ENVS
            }
            by_scen[sid]["TOTAL"] = sum(by_scen[sid][env] for env in ENVS)
        by_env_tot = {env: sum(1 for r in rows if r["env"] == env) for env in ENVS}
        by_env_tot["TOTAL"] = len(rows)
        return {"by_scenario": by_scen, "by_env_totals": by_env_tot}

    non_designated_breakdown = Counter(
        (r["env"], r["scenario"], r["title"], r["truth"], r["rule_technique"])
        for r in secondary_rows
        if not r["designated_rule"]
    )

    return {
        "primary": primary_rows,
        "secondary": secondary_rows,
        "counts": {
            "primary": _counts_table(primary_rows),
            "secondary": _counts_table(secondary_rows),
            "non_designated_in_secondary": [
                {
                    "env": k[0],
                    "scenario": k[1],
                    "title": k[2],
                    "truth": k[3],
                    "rule_technique": k[4],
                    "count": n,
                }
                for k, n in sorted(non_designated_breakdown.items())
            ],
            "excluded_non_attack_alerts": {
                "reasons": {
                    "benign": "Outside scenario windows, overlapping benign action (+/-2 s) -> P2 false positive.",
                    "attack_collateral": "Inside scenario window from another lab container, non-lab helper container, or host attack_scripts/ runner.",
                    "unattributed": "Host event not matching scenario script or benign workload.",
                    "infrastructure": "Runtime container orchestration process (runc/crun/containerd-shim/...) or Podman Aardvark-dns gateway DNS (<subnet>.0.1:53).",
                    "setup": "Setup action such as grafana_setup.",
                    "ambiguous": "Overlaps both scenario window and benign action.",
                },
                "by_env": {env: dict(sorted(excluded_by_env[env].items())) for env in ENVS},
                "totals": dict(sorted(excluded_total_by_reason.items())),
                "total_excluded": sum(excluded_total_by_reason.values()),
            },
        },
        "shape_audit": {
            "total_checked": len(secondary_rows),
            "shape_failure_count": len(shape_failures),
            "shape_failures": shape_failures[:25],
        },
        "query_audit": {
            "query_forms": list(QUERY_FORMS),
            "stock_templates_injected_in_memory": inject_stock_templates,
            "stock_template_count_loaded": len(stock_templates),
            "stock_injected_alert_count_secondary": sum(stock_injected_rule_counts.values()),
            "stock_injected_distinct_rules": len(stock_injected_rule_counts),
            "track_a_error_count": len(track_a_errors),
            "track_a_errors": track_a_errors,
            "flag_counts": dict(sorted(query_flag_counts.items())),
            "aname_bracket_na_examples": aname_na_examples,
            "normalizer_cross_scenario_rewrite_examples": normalizer_mismatch_examples,
        },
        "leakage_audit": {
            "forbidden_phrase_count": len(phrases),
            "total_track_b_rows_checked": len(secondary_rows),
            "failure_count": len(track_b_failures),
            "failures": track_b_failures[:25],
        },
    }
