"""P4 Leave-One-Technique-Out (LOTO) generalisation analysis (ENV2 A8b-2).

For each of the 23 techniques with PRIMARY rows (S20=T1098 and S26=T1564.001 have 0 rows),
removes all rules mapped to that technique from K_ALL (91 non-empty-technique rules), rebuilds
the 'auto' corpus_full KB index, and evaluates DAHR and BM25 on that held-out technique's
PRIMARY rows using the primary Track A form ('raw').

Track B uses the unmodified MITRE ATT&CK corpus with use_field=False and no generated detector
knowledge, so Track B is unaffected by knowledge removal.
"""

from __future__ import annotations

import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "rag_engine" / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "rag_engine" / "src"))

from sentinelmesh_x.data import clean_record, load_corpus  # noqa: E402
from sentinelmesh_x.knowledge_gen import DetectorKnowledge  # noqa: E402
from sentinelmesh_x.retrieval import (  # noqa: E402
    DAHRConfig,
    KBIndex,
    make_records,
    rank_bm25,
    rank_dahr,
)

from analysis_env2.dataset import LoadedDataset, load_dataset
from analysis_env2.kb_builder import build_knowledge_sets, make_index_from_knowledge
from analysis_env2.p3_metrics import (
    CORPUS_NAME,
    METRIC_NAMES,
    PRIMARY_TRACK_A_FORM,
    load_frozen_dahr_configs,
    metric_matrix_from_ranks,
    rank_of_exact_truth,
)
from analysis_env2.p3_rows import ENVS, build_p3_rows
from analysis_env2.stats_utils import (
    BOOT_DRAWS_DEFAULT,
    BOOT_SEED_DEFAULT,
    exact_mcnemar,
    one_way_cluster_bootstrap_matrix,
)


def build_loto_index_for_technique(
    k_all_non_empty: Sequence[DetectorKnowledge],
    held_out_technique: str,
    *,
    corpus: str = CORPUS_NAME,
    clean_mitre_text_by_id: Optional[Mapping[str, str]] = None,
) -> Tuple[KBIndex, List[DetectorKnowledge]]:
    """Remove all knowledge for `held_out_technique` and rebuild an isolated Track A KBIndex."""
    removed = [d for d in k_all_non_empty if d.technique == held_out_technique]
    if not removed:
        raise ValueError(f"No rules found in K_ALL for held-out technique {held_out_technique!r}")
    remaining = [d for d in k_all_non_empty if d.technique != held_out_technique]

    # When `attach_to_techniques` is None, `make_index_from_knowledge` attaches generated
    # `to_kb_signature` only for techniques in `remaining`; `held_out_technique` keeps
    # its unmodified base `clean_record` MITRE corpus text and receives zero FieldChannel rules.
    ix = make_index_from_knowledge(remaining, corpus=corpus, with_field=True, lexicon=False)

    # Verify zero residual field knowledge or generated KB text for the held-out technique.
    if ix.field is not None and held_out_technique in getattr(ix.field, "by_tech", {}):
        raise AssertionError(f"Residual FieldChannel entries remain for {held_out_technique!r}")
    if clean_mitre_text_by_id is not None and held_out_technique in ix.pos:
        rec = ix.recs[ix.pos[held_out_technique]]
        if rec.text != clean_mitre_text_by_id[held_out_technique]:
            raise AssertionError(
                f"Residual generated text remains for {held_out_technique!r}"
            )
    return ix, removed


def _summarize_with_technique_bootstrap(
    ranks: Sequence[int],
    techniques: Sequence[str],
    *,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    mat = metric_matrix_from_ranks(ranks)
    boot = one_way_cluster_bootstrap_matrix(mat, techniques, seed=seed, draws=draws)
    out: Dict[str, Any] = {
        "n": int(len(ranks)),
        "n_techniques": boot["n_clusters"],
        "bootstrap_mode": "one_way_technique_clusters",
        "draws": boot["draws"],
        "seed": boot["seed"],
    }
    for col_idx, m_name in enumerate(METRIC_NAMES):
        out[m_name] = boot["point"][col_idx]
        out[f"{m_name}_ci95"] = boot["ci95"][col_idx]
    return out


def run_p4_loto(
    dataset: Optional[LoadedDataset] = None,
    p3_data: Optional[Dict[str, Any]] = None,
    *,
    repo_root: Path = REPO_ROOT,
    form: str = PRIMARY_TRACK_A_FORM,
    seed: int = BOOT_SEED_DEFAULT,
    draws: int = BOOT_DRAWS_DEFAULT,
) -> Dict[str, Any]:
    """Run Leave-One-Technique-Out evaluation over the 23 active techniques in PRIMARY."""
    t0 = time.perf_counter()
    if dataset is None:
        dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    if p3_data is None:
        p3_data = build_p3_rows(dataset, inject_stock_templates=True)

    primary_rows = p3_data["primary"]
    ks = build_knowledge_sets(repo_root)
    k_all_dks: List[DetectorKnowledge] = [d for d in ks["dks_k_all"] if d.technique]
    k_all_hash = ks["summary_k_all"]["sha256_non_empty_techniques"]

    cfg_a: DAHRConfig = load_frozen_dahr_configs(repo_root)["track_a"]
    clean_mitre_recs = make_records(
        [clean_record(raw) for raw in load_corpus(CORPUS_NAME)],
        use_mitre_sigs=True,
    )
    clean_mitre_text_by_id = {r.id: r.text for r in clean_mitre_recs}

    rows_by_tech: Dict[str, List[Mapping[str, Any]]] = defaultdict(list)
    for row in primary_rows:
        rows_by_tech[str(row["truth"])].append(row)

    active_techniques = sorted(rows_by_tech.keys())
    if len(active_techniques) != 23:
        raise RuntimeError(
            f"Expected 23 active PRIMARY techniques (S20/S26 absent), found {len(active_techniques)}: {active_techniques}"
        )

    per_technique_rows: List[Dict[str, Any]] = []
    pooled_ranks: Dict[str, List[int]] = {"dahr": [], "bm25": []}
    pooled_envs: List[str] = []
    pooled_techs: List[str] = []

    for tech in active_techniques:
        ix_loto, removed_dks = build_loto_index_for_technique(
            k_all_dks,
            tech,
            corpus=CORPUS_NAME,
            clean_mitre_text_by_id=clean_mitre_text_by_id,
        )
        t_rows = rows_by_tech[tech]
        scenarios = sorted({str(r["scenario"]) for r in t_rows})
        queries = [str(r["queries"][form]) for r in t_rows]
        alerts = [r["alert"] for r in t_rows]

        dahr_ranks = [
            rank_of_exact_truth(rank_dahr(ix_loto, q, a, cfg_a).ids, tech)
            for q, a in zip(queries, alerts)
        ]
        bm25_cache: Dict[str, List[str]] = {}
        bm25_ranks: List[int] = []
        for q in queries:
            if q not in bm25_cache:
                bm25_cache[q] = rank_bm25(ix_loto, q).ids
            bm25_ranks.append(rank_of_exact_truth(bm25_cache[q], tech))

        pooled_ranks["dahr"].extend(dahr_ranks)
        pooled_ranks["bm25"].extend(bm25_ranks)
        pooled_envs.extend(str(r["env"]) for r in t_rows)
        pooled_techs.extend([tech] * len(t_rows))

        for method, rks in (("dahr", dahr_ranks), ("bm25", bm25_ranks)):
            mat = metric_matrix_from_ranks(rks)
            means = mat.mean(axis=0)
            env_p1 = {}
            for env in ENVS:
                e_idx = [i for i, r in enumerate(t_rows) if r["env"] == env]
                env_p1[f"{env.lower()}_p1"] = (
                    float(np.mean([1.0 if rks[i] == 1 else 0.0 for i in e_idx])) if e_idx else None
                )
                env_p1[f"{env.lower()}_n"] = len(e_idx)
            per_technique_rows.append(
                {
                    "technique": tech,
                    "scenarios": ",".join(scenarios),
                    "method": method,
                    "form": form,
                    "n": len(t_rows),
                    "n_rules_removed": len(removed_dks),
                    "removed_rules": [d.rule_name or d.detector_id for d in removed_dks],
                    **{m: float(means[i]) for i, m in enumerate(METRIC_NAMES)},
                    **env_p1,
                }
            )

    summary_rows: List[Dict[str, Any]] = []
    paired_loto_rows: List[Dict[str, Any]] = []

    scopes: List[Tuple[str, List[int]]] = [
        (env, [i for i, e in enumerate(pooled_envs) if e == env]) for env in ENVS
    ]
    scopes.append(("POOLED", list(range(len(pooled_techs)))))

    for scope_env, idx_list in scopes:
        sub_techs = [pooled_techs[i] for i in idx_list]
        for method in ("dahr", "bm25"):
            sub_ranks = [pooled_ranks[method][i] for i in idx_list]
            stats_dict = _summarize_with_technique_bootstrap(
                sub_ranks, sub_techs, seed=seed, draws=draws
            )
            summary_rows.append(
                {
                    "scope": scope_env,
                    "method": method,
                    "track": "A",
                    "kb": "K_ALL_LOTO",
                    "form": form,
                    "row_set": "PRIMARY",
                    **stats_dict,
                }
            )

        mc = exact_mcnemar(
            [1 if pooled_ranks["dahr"][i] == 1 else 0 for i in idx_list],
            [1 if pooled_ranks["bm25"][i] == 1 else 0 for i in idx_list],
        )
        paired_loto_rows.append(
            {
                "scope": scope_env,
                "method_a": "dahr_loto",
                "method_b": "bm25_loto",
                "form": form,
                **mc,
            }
        )

    elapsed_s = time.perf_counter() - t0
    return {
        "metadata": {
            "row_set": "PRIMARY",
            "form": form,
            "kb_base": "K_ALL",
            "kb_base_hash": k_all_hash,
            "active_techniques_count": len(active_techniques),
            "active_techniques": active_techniques,
            "absent_study_techniques": ["T1098", "T1564.001"],
            "absent_scenarios_note": "S20 (T1098) and S26 (T1564.001) fired 0 designated alerts and have no PRIMARY rows.",
            "track_b_note": (
                "Track B uses the unmodified MITRE ATT&CK corpus ('mitre') with use_field=False and "
                "zero generated detector knowledge; therefore Track B is completely unaffected by LOTO "
                "knowledge removal and retains its P3 performance unchanged."
            ),
            "track_a_dahr_config": cfg_a.__dict__,
            "bootstrap_draws": draws,
            "bootstrap_seed": seed,
            "elapsed_seconds": round(elapsed_s, 3),
        },
        "summary_rows": summary_rows,
        "paired_rows": paired_loto_rows,
        "per_technique_rows": per_technique_rows,
    }
