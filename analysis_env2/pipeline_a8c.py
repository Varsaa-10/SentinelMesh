"""Shared Step-2/A8c components: exact frozen calibrator refit and SafePipeline wiring.

Preserves every frozen artifact unchanged (`sentinelmesh_x/calibration.py`,
`sentinelmesh_x/safety.py`, `sentinelmesh_x/pipeline.py`, `eval/alert_query.py`,
`eval/ground_truth.json`).
"""

from __future__ import annotations

import copy
import json
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))
if str(REPO_ROOT / "sentinelmesh_x" / "experiments") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "sentinelmesh_x" / "experiments"))

import bench  # noqa: E402
import common  # noqa: E402
import m1_common  # noqa: E402
from eval.alert_query import QUERY_FORMS, build_query  # noqa: E402
from sentinelmesh_x.audit import AuditLog  # noqa: E402
from sentinelmesh_x.calibration import (  # noqa: E402
    FEATURES,
    Calibrator,
    brier,
    ece,
    features,
    reliability,
)
from sentinelmesh_x import calib_eval  # noqa: E402
from sentinelmesh_x.pipeline import SafePipeline  # noqa: E402
from sentinelmesh_x.retrieval import (  # noqa: E402
    DAHRConfig,
    KBIndex,
    dahr_combine,
    dahr_components,
    tokenize,
)
from sentinelmesh_x.safety import (  # noqa: E402
    DESTRUCTIVE,
    PolicyConfig,
    PolicyEngine,
    SEV_ORDER,
    impact_route,
    trusted_view,
)

from analysis_env2.kb_builder import build_knowledge_sets, make_index_from_knowledge, study_25_techniques
from analysis_env2.p3_rows import ensure_stock_templates_loaded

ENVS: Tuple[str, ...] = ("E1", "E2", "E3")
ORIG_8_PRE_ENV2: Tuple[str, ...] = (
    "T1003.008",
    "T1021",
    "T1041",
    "T1070",
    "T1078",
    "T1110",
    "T1190",
    "T1212",
)
CALIBRATION_V2_PATH = REPO_ROOT / "results_x_v2" / "calibration_v2.json"
CALIBRATION_V1_PATH = REPO_ROOT / "results_x" / "calibration.json"
DAHR_TUNED_PATH = REPO_ROOT / "results_x" / "dahr_tuned.json"

ALL_GATE_REASONS: Tuple[str, ...] = (
    "retrieval_unavailable_or_failed",
    "knowledge_integrity_failure",
    "unknown_or_unsupported_technique",
    "missing_critical_evidence",
    "conflicting_evidence",
    "no_trusted_corroboration",
    "low_calibrated_confidence",
    "destructive_action_requires_human_approval",
)

AUTO_CORRECT_TARGET_SCENARIOS: Tuple[str, ...] = ("S15", "S17", "S24", "S25")
UNTESTABLE_AUTO_SCENARIO: str = "S26"


def load_track_a_dahr_config(repo_root: Path = REPO_ROOT) -> DAHRConfig:
    """Load the frozen Track A tuned DAHR configuration."""
    d = json.loads((repo_root / "results_x" / "dahr_tuned.json").read_text(encoding="utf-8"))["best"]
    return DAHRConfig(**d)


def read_env_container_prefixes(repo_root: Path = REPO_ROOT) -> Dict[str, str]:
    """Read CONTAINER_PREFIX from env/E1.env, env/E2.env, env/E3.env."""
    prefixes: Dict[str, str] = {}
    for env in ENVS:
        p = repo_root / "env" / f"{env}.env"
        prefix = ""
        for line in p.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*CONTAINER_PREFIX\s*=\s*([A-Za-z0-9_-]+)\s*$", line)
            if m:
                prefix = m.group(1)
                break
        if not prefix:
            raise ValueError(f"CONTAINER_PREFIX missing in {p}")
        prefixes[env] = prefix
    return prefixes


def build_severity_by_technique(ground_truth: Mapping[str, Any]) -> Dict[str, int]:
    """Build severity_by_technique identically to sentinelmesh_x/experiments/m6_adaptive.py."""
    sev: Dict[str, int] = {}
    for sid, meta in ground_truth.get("scenarios", {}).items():
        if sid == "S10":
            continue
        tid = meta["technique_id"]
        sev[tid] = max(sev.get(tid, 0), int(meta["severity"]))
    return sev


def build_service_criticality_map(
    ground_truth: Mapping[str, Any],
    *,
    include_env_prefixes: bool = True,
    repo_root: Path = REPO_ROOT,
) -> Dict[str, int]:
    """Build criticality_by_service matching SafePipeline and Plan Section 3.

    Base keys strip ``sentinelmesh-`` cleanly matching ``m6_adaptive.py`` (producing
    ``webapp: 4, authservice: 5, database: 5, logcollector: 3, dashboard: 3, debug: 3``).
    When ``include_env_prefixes`` is True, also maps ``smx-<svc>`` and ``sme3-<svc>``
    (from ``env/E*.env`` ``CONTAINER_PREFIX``) because unmodified ``SafePipeline.process``
    strips only ``sentinelmesh-``. ``host`` and unknown remain unmapped so ``SafePipeline``
    falls back to ``5``.
    """
    base_crit: Dict[str, int] = {
        v["target_container"].replace("sentinelmesh-", ""): int(v["asset_criticality"])
        for k, v in ground_truth.get("scenarios", {}).items()
        if k != "S10"
    }
    if not include_env_prefixes:
        return base_crit

    prefixes = read_env_container_prefixes(repo_root)
    out = dict(base_crit)
    for env, prefix in prefixes.items():
        if prefix == "sentinelmesh":
            continue
        for svc, val in base_crit.items():
            out[f"{prefix}-{svc}"] = val
    return out


def expected_route_from_section3(severity: int, criticality: int) -> str:
    """Compute Plan Section 3 oracle impact route: risk = sev * crit / 25."""
    risk = (int(severity) * int(criticality)) / 25.0
    if risk < 0.40:
        return "auto"
    if risk < 0.60:
        return "analyst"
    return "admin"


def scenario_expected_routes(ground_truth: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Return Section 3 expected route and components for every scenario S1..S29."""
    scenarios = ground_truth["scenarios"]
    crit_map = build_service_criticality_map(ground_truth, include_env_prefixes=False)
    out: Dict[str, Dict[str, Any]] = {}
    for sid in sorted(scenarios.keys(), key=lambda s: int(s[1:])):
        meta = scenarios[sid]
        sev = int(meta["severity"])
        target_svc = str(meta["target_container"]).replace("sentinelmesh-", "")
        crit = int(crit_map.get(target_svc, meta["asset_criticality"]))
        risk = (sev * crit) / 25.0
        exp = expected_route_from_section3(sev, crit)
        # Note S9 GT has asset_criticality=5 on webapp while Section 3 webapp=4; both give admin (0.80 vs 1.00).
        exp_gt_row = expected_route_from_section3(sev, int(meta["asset_criticality"]))
        if exp != exp_gt_row:
            raise ValueError(f"{sid}: route mismatch between service crit ({exp}) and row crit ({exp_gt_row})")
        out[sid] = {
            "scenario": sid,
            "technique_id": meta["technique_id"],
            "severity": sev,
            "target_service": target_svc,
            "criticality": crit,
            "risk": risk,
            "expected_route": exp,
            "expected_order": SEV_ORDER[exp],
            "auto_where_correct_target": sid in AUTO_CORRECT_TARGET_SCENARIOS,
        }
    return out


def _m1_pool_track_a(rows: Sequence[Mapping[str, Any]], seed: int, ixs: Mapping[str, KBIndex], cfg_a: DAHRConfig) -> List[Dict[str, Any]]:
    """Exact Track A pool loop copied from sentinelmesh_x/experiments/m1_calibration.py."""
    import random

    pert = [("none", 0.0), ("drop", 0.3), ("noise", 0.15), ("rename", 0.5)]
    rng = random.Random(seed)
    out: List[Dict[str, Any]] = []
    for row in rows:
        for mode, p in pert:
            a = row["alert"] if mode == "none" else m1_common.perturb_alert(row["alert"], mode, p, rng)
            r = m1_common.requery(row, a)
            for form in m1_common.QUERY_FORMS:
                for cond, ix in ixs.items():
                    c = dahr_combine(dahr_components(ix, r["queries"][form], a, use_field=True), cfg_a)
                    top = c.ids[0]
                    rec = ix.recs[ix.pos[top]]
                    src = (a.get("source") or "").replace("-", "_")
                    sa = 0.5 if not rec.sources else float(src in rec.sources)
                    out.append(
                        {
                            "original_alert_id": f"{row['run']}|{row['slot']}",
                            "run": row["run"],
                            "pert": mode,
                            "form": form,
                            "cond": cond,
                            "ok": int(top == row["truth"]),
                            "x": features(c.parts, c.scores, sa),
                        }
                    )
    return out


_FROZEN_CAL_BUNDLE: Optional[Dict[str, Any]] = None


def refit_and_verify_frozen_calibrator(*, force_refit: bool = False) -> Dict[str, Any]:
    """Refit the frozen M1 Track A Calibrator and verify exact reproduction against results_x_v2/calibration_v2.json.

    Scopes ``targets()`` temporarily to ``ORIG_8_PRE_ENV2`` (the exact 8 techniques present in
    ``eval/ground_truth.json`` at ``freeze-before-env2``) while building ``corpus_full`` indexes,
    so no post-freeze S11-S29 target IDs alter the fitted logistic regression weights.
    """
    global _FROZEN_CAL_BUNDLE
    if _FROZEN_CAL_BUNDLE is not None and not force_refit:
        return _FROZEN_CAL_BUNDLE

    orig_common_targets = common.targets
    orig_m1_targets = m1_common.targets
    orig_bench_targets = bench.targets

    try:
        scoped_targets = lambda: set(ORIG_8_PRE_ENV2)  # noqa: E731
        common.targets = scoped_targets
        m1_common.targets = scoped_targets
        bench.targets = scoped_targets

        sets = m1_common.alert_sets()
        cfg_a = m1_common.tuned_cfg()
        ixs = {c: common.make_index("corpus_full", c) for c in ("mitre", "expert", "auto")}

        dev = _m1_pool_track_a(sets["dev"], 1, ixs, cfg_a)
        test = _m1_pool_track_a(sets["test"], 2, ixs, cfg_a)
    finally:
        common.targets = orig_common_targets
        m1_common.targets = orig_m1_targets
        bench.targets = orig_bench_targets

    cal = Calibrator().fit([r["x"] for r in dev], [r["ok"] for r in dev])
    p_dev = cal.predict([r["x"] for r in dev])
    y_dev = np.array([r["ok"] for r in dev], dtype=float)
    p_test = cal.predict([r["x"] for r in test])
    y_test = np.array([r["ok"] for r in test], dtype=float)
    raw_mask = np.array([r["form"] == "raw" for r in test], dtype=bool)

    coef_rounded = dict(zip(FEATURES, cal.m.coef_[0].round(3).tolist()))
    slope_int = calib_eval.slope_intercept(p_test, y_test)
    rel_test = reliability(p_test, y_test)

    stored_v2 = json.loads(CALIBRATION_V2_PATH.read_text(encoding="utf-8"))["A"]
    stored_v1 = json.loads(CALIBRATION_V1_PATH.read_text(encoding="utf-8"))

    stored_overall = stored_v2["overall"]["learned_LR"]
    stored_raw = stored_v2["by_query_form"]["raw"]["learned_LR"]
    stored_rel = stored_overall["reliability"]

    brier_test = brier(p_test, y_test)
    ece10_test = ece(p_test, y_test)
    brier_raw = brier(p_test[raw_mask], y_test[raw_mask])
    ece10_raw = ece(p_test[raw_mask], y_test[raw_mask])

    diffs = {
        "coef_exact_match": coef_rounded == stored_v2["coef"] == stored_v1["coef"],
        "test_overall_acc_diff": abs(float(y_test.mean()) - float(stored_v2["overall"]["accuracy"])),
        "test_overall_brier_diff": abs(brier_test - float(stored_overall["brier"]["value"])),
        "test_overall_ece10_diff": abs(ece10_test - float(stored_overall["ece10"]["value"])),
        "test_raw_brier_diff": abs(brier_raw - float(stored_raw["brier"]["value"])),
        "test_raw_ece10_diff": abs(ece10_raw - float(stored_raw["ece10"]["value"])),
        "slope_diff": abs(float(slope_int["slope"]) - float(stored_overall["slope_intercept"]["slope"])),
        "intercept_diff": abs(
            float(slope_int["intercept"]) - float(stored_overall["slope_intercept"]["intercept"])
        ),
        "reliability_bins_count_equal": len(rel_test) == len(stored_rel),
        "reliability_max_conf_diff": max(
            abs(float(a["conf"]) - float(b["conf"])) for a, b in zip(rel_test, stored_rel)
        ),
        "reliability_max_acc_diff": max(
            abs(float(a["acc"]) - float(b["acc"])) for a, b in zip(rel_test, stored_rel)
        ),
        "reliability_n_exact": all(int(a["n"]) == int(b["n"]) and int(a["bin"]) == int(b["bin"]) for a, b in zip(rel_test, stored_rel)),
    }

    tol = 1e-12
    assert diffs["coef_exact_match"], f"Calibrator coef mismatch: {coef_rounded} vs {stored_v2['coef']}"
    assert diffs["test_overall_acc_diff"] <= tol
    assert diffs["test_overall_brier_diff"] <= tol
    assert diffs["test_overall_ece10_diff"] <= tol
    assert diffs["test_raw_brier_diff"] <= tol
    assert diffs["test_raw_ece10_diff"] <= tol
    assert diffs["slope_diff"] <= tol
    assert diffs["intercept_diff"] <= tol
    assert diffs["reliability_bins_count_equal"]
    assert diffs["reliability_n_exact"]
    assert diffs["reliability_max_conf_diff"] <= tol
    assert diffs["reliability_max_acc_diff"] <= tol

    bundle = {
        "calibrator": cal,
        "features": list(FEATURES),
        "coef_raw": [float(v) for v in cal.m.coef_[0].tolist()],
        "coef_rounded3": coef_rounded,
        "intercept": float(cal.m.intercept_[0]),
        "targets_used": list(ORIG_8_PRE_ENV2),
        "dev_summary": {
            "n_dev_original_alerts": len({r["original_alert_id"] for r in dev}),
            "n_dev_observations": len(dev),
            "accuracy": float(y_dev.mean()),
            "brier": brier(p_dev, y_dev),
            "ece10": ece(p_dev, y_dev),
            "ece_adaptive": ece(p_dev, y_dev, adaptive=True),
            "slope_intercept": calib_eval.slope_intercept(p_dev, y_dev),
        },
        "test_reference": {
            "source_file": "results_x_v2/calibration_v2.json",
            "n_test_original_alerts": int(stored_v2["overall"]["n_original_alerts"]),
            "n_test_observations": int(stored_v2["overall"]["n_transformed_observations"]),
            "overall_accuracy": float(y_test.mean()),
            "overall_brier": brier_test,
            "overall_brier_ci95": list(stored_overall["brier"]["ci95"]),
            "overall_ece10": ece10_test,
            "overall_ece10_ci95": list(stored_overall["ece10"]["ci95"]),
            "overall_slope_intercept": slope_int,
            "overall_reliability": rel_test,
            "raw_form_accuracy": float(stored_v2["by_query_form"]["raw"]["accuracy"]),
            "raw_form_brier": brier_raw,
            "raw_form_brier_ci95": list(stored_raw["brier"]["ci95"]),
            "raw_form_ece10": ece10_raw,
            "raw_form_ece10_ci95": list(stored_raw["ece10"]["ci95"]),
            "raw_form_slope_intercept": dict(stored_raw["slope_intercept"]),
        },
        "reproduction_check": {
            "verified": True,
            "tolerance": tol,
            **diffs,
        },
    }
    _FROZEN_CAL_BUNDLE = bundle
    return bundle


def build_pipeline_resources(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Build reusable frozen KB indexes, calibrated model, DAHR config, and GT maps."""
    ensure_stock_templates_loaded()
    ks = build_knowledge_sets(repo_root)
    ix_k_all = make_index_from_knowledge(ks["dks_k_all"], corpus="corpus_full", with_field=True)
    ix_k_designated = make_index_from_knowledge(
        ks["dks_k_designated"], corpus="corpus_full", with_field=True
    )
    gt = json.loads((repo_root / "eval" / "ground_truth.json").read_text(encoding="utf-8"))
    cal_bundle = refit_and_verify_frozen_calibrator()
    cfg_a = load_track_a_dahr_config(repo_root)
    return {
        "knowledge_sets": ks,
        "ix_k_all": ix_k_all,
        "ix_k_designated": ix_k_designated,
        "cfg_track_a": cfg_a,
        "cal_bundle": cal_bundle,
        "calibrator": cal_bundle["calibrator"],
        "ground_truth": gt,
        "severity_by_technique": build_severity_by_technique(gt),
        "criticality_by_service_prefixed": build_service_criticality_map(
            gt, include_env_prefixes=True, repo_root=repo_root
        ),
        "criticality_by_service_bare": build_service_criticality_map(
            gt, include_env_prefixes=False, repo_root=repo_root
        ),
        "supported_25": study_25_techniques(repo_root),
        "supported_8": sorted(ORIG_8_PRE_ENV2),
        "expected_routes": scenario_expected_routes(gt),
    }


def make_safe_pipeline(
    *,
    ix: KBIndex,
    cfg: DAHRConfig,
    calibrator: Calibrator,
    supported_techniques: Sequence[str],
    severity_by_technique: Dict[str, int],
    criticality_by_service: Dict[str, int],
    kb_version: str,
    policy_config: Optional[PolicyConfig] = None,
    audit_path: Optional[Path] = None,
) -> SafePipeline:
    """Construct an untouched SafePipeline instance with frozen defaults."""
    if audit_path is None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="smx_a8c_"))
        audit_path = tmp_dir / "audit.jsonl"
    return SafePipeline(
        index=ix,
        cfg=cfg,
        calibrator=calibrator,
        policy=PolicyEngine(policy_config or PolicyConfig()),  # tau=0.9, min_field_coverage=0.3, require_trusted_support=True
        audit=AuditLog(audit_path),
        kb_version=kb_version,
        integrity_ok=True,
        supported=list(supported_techniques),
        sev_by_technique=severity_by_technique,
        crit_by_service=criticality_by_service,
        query_builder=lambda a: build_query(a, "raw"),
    )


class FrozenPipelineEvaluator:
    """Lossless cached evaluator producing bit-for-bit identical results to SafePipeline.process.

    Caches:
      1) Text-channel component pieces (``sem_n``, ``bm_n``, ``hier_n``, ``oov``, ``margin``, ``sem_top``)
         keyed on ``tuple(tokenize(query, suppress_numeric=True))`` because TF-IDF, BM25, and
         hierarchy depend strictly on the tokenized query.
      2) Full pipeline decision keyed on exact discretized upstream pipeline inputs:
         ``(tokF, tokT, src, service, fldF_sig, covF, fldT_sig, covT)``.
    """

    def __init__(
        self,
        *,
        ix: KBIndex,
        cfg: DAHRConfig,
        calibrator: Calibrator,
        supported_techniques: Sequence[str],
        severity_by_technique: Dict[str, int],
        criticality_by_service: Dict[str, int],
        policy_config: Optional[PolicyConfig] = None,
        kb_version: str = "K_ALL",
    ) -> None:
        self.pipeline = make_safe_pipeline(
            ix=ix,
            cfg=cfg,
            calibrator=calibrator,
            supported_techniques=supported_techniques,
            severity_by_technique=severity_by_technique,
            criticality_by_service=criticality_by_service,
            kb_version=kb_version,
            policy_config=policy_config,
        )
        self.ix = ix
        self.cfg = cfg
        self.cal = calibrator
        self.policy = self.pipeline.policy
        self.supported = set(supported_techniques)
        self.sev = dict(severity_by_technique)
        self.crit = dict(criticality_by_service)
        self._text_cache: Dict[Tuple[str, ...], Dict[str, Any]] = {}
        self._decision_cache: Dict[Any, Dict[str, Any]] = {}
        self.stats = {"total_calls": 0, "unique_text_keys": 0, "unique_decision_keys": 0}

    def _text_components(self, q: str) -> Dict[str, Any]:
        key = tuple(tokenize(q, suppress_numeric=True))
        cached = self._text_cache.get(key)
        if cached is not None:
            return cached
        # Note: dahr_components uses ix.tf.scores(q), ix.bm.scores(q), _hier_scores, oov_ratio(q)
        comp = dahr_components(self.ix, q, alert=None, top_ms=(self.cfg.top_m,), use_field=False)
        cached = {
            "sem_n": comp.sem_n,
            "bm_n": comp.bm_n,
            "hier_n": comp.hier_n,
            "oov": comp.oov,
            "margin": comp.margin,
            "sem_top": comp.sem_top,
        }
        self._text_cache[key] = cached
        self.stats["unique_text_keys"] = len(self._text_cache)
        return cached

    def _field_vector(self, alert: Dict[str, Any]) -> Tuple[np.ndarray, float, Tuple[Tuple[int, float], ...]]:
        N = len(self.ix.recs)
        fld = np.zeros(N, dtype=float)
        cov = 0.0
        if self.ix.field is not None:
            for tid, (s, c) in self.ix.field.per_technique(alert).items():
                if tid in self.ix.pos:
                    fld[self.ix.pos[tid]] = s
                    cov = max(cov, c if s > 0 else 0.0)
        nz = tuple((int(i), float(fld[i])) for i in np.flatnonzero(fld))
        return fld, float(cov), nz

    def evaluate_alert(self, alert: Mapping[str, Any]) -> Dict[str, Any]:
        """Return exact SafePipeline decision outputs + diagnostic fields without mutating alert."""
        self.stats["total_calls"] += 1
        a = self.pipeline._san(copy.deepcopy(dict(alert)))
        try:
            q_full = build_query(a, "raw")
        except ValueError:
            q_full = ""
        tv = trusted_view(a)
        try:
            q_trusted = build_query(tv, "raw")
        except ValueError:
            q_trusted = ""

        tok_f = tuple(tokenize(q_full, suppress_numeric=True))
        tok_t = tuple(tokenize(q_trusted, suppress_numeric=True))
        src = (a.get("source") or "").replace("-", "_")
        service = str(a.get("service") or (a.get("event") or {}).get("container.name", "")).replace(
            "sentinelmesh-", ""
        )

        fld_f, cov_f, nz_f = self._field_vector(a)
        fld_t, cov_t, nz_t = self._field_vector(tv)

        dkey = (tok_f, tok_t, src, service, nz_f, float(cov_f), nz_t, float(cov_t))
        cached = self._decision_cache.get(dkey)
        if cached is not None:
            return cached

        tc_f = self._text_components(q_full)
        tc_t = self._text_components(q_trusted)

        from sentinelmesh_x.retrieval import Components

        cF = Components(
            sem_n=tc_f["sem_n"],
            bm_n=tc_f["bm_n"],
            fld=fld_f,
            hier_n=tc_f["hier_n"],
            cov=cov_f,
            oov=tc_f["oov"],
            margin=tc_f["margin"],
            sem_top=tc_f["sem_top"],
            ids=self.ix.ids,
        )
        cT = Components(
            sem_n=tc_t["sem_n"],
            bm_n=tc_t["bm_n"],
            fld=fld_t,
            hier_n=tc_t["hier_n"],
            cov=cov_t,
            oov=tc_t["oov"],
            margin=tc_t["margin"],
            sem_top=tc_t["sem_top"],
            ids=self.ix.ids,
        )

        rkF = dahr_combine(cF, self.cfg)
        rkT = dahr_combine(cT, self.cfg)
        pred = rkF.ids[0]
        tpred = rkT.ids[0]
        rec = self.ix.recs[self.ix.pos[pred]]
        src_agree = 0.5 if not rec.sources else float(src in rec.sources)
        feat_vec = features(rkF.parts, rkF.scores, src_agree)
        conf = float(self.cal.predict([feat_vec])[0])
        trusted_support = bool(tpred == pred and cT.fld.max() > 0)
        conflict = bool(tpred != pred)
        pred_sev = self.sev.get(pred, 5)
        svc_crit = self.crit.get(service, 5)
        cand_sevs = tuple(self.sev.get(i, 5) for i in rkF.ids[:3])

        from sentinelmesh_x.safety import DecisionInput

        inp = DecisionInput(
            predicted_technique=pred,
            calibrated_confidence=conf,
            supported_techniques=sorted(self.supported),
            field_coverage=float(cF.cov),
            trusted_support=trusted_support,
            conflict=conflict,
            integrity_ok=True,
            retrieval_ok=True,
            missing_critical=False,
            severity=pred_sev,
            asset_criticality=svc_crit,
            requested_action="log_only",
            candidate_severities=cand_sevs,
        )
        dec = self.policy.decide(inp)
        res = {
            "predicted_technique": pred,
            "trusted_predicted_technique": tpred,
            "confidence": conf,
            "routing_decision": dec.route,
            "abstained": bool(dec.abstain),
            "permitted": bool(dec.automatic_action_permitted),
            "decision_reason": list(dec.reasons),
            "field_coverage": float(cF.cov),
            "trusted_support": trusted_support,
            "conflict": conflict,
            "trusted_field_max": float(cT.fld.max()),
            "service_extracted": service,
            "severity_used": int(pred_sev),
            "criticality_used": int(svc_crit),
            "impact_route_no_gate": impact_route(pred_sev, svc_crit),
            "src_agree": float(src_agree),
        }
        self._decision_cache[dkey] = res
        self.stats["unique_decision_keys"] = len(self._decision_cache)
        return res
