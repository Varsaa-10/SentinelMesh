"""Secondary external comparison baselines (ATTACK-BERT and CTID TRAM)."""

from sentinelmesh_x.baselines.attack_bert import AttackBertRetriever, dense_window_params
from sentinelmesh_x.baselines.match import (
    match_rank,
    matches_technique,
    parent_technique,
    study_techniques,
    technique_coverage,
)
from sentinelmesh_x.baselines.tram import (
    CLASSES,
    TRAM_REPO,
    TRAM_REPO_COMMIT,
    TramClassifier,
    create_subsequences,
)

__all__ = [
    "AttackBertRetriever",
    "CLASSES",
    "TRAM_REPO",
    "TRAM_REPO_COMMIT",
    "TramClassifier",
    "create_subsequences",
    "dense_window_params",
    "match_rank",
    "matches_technique",
    "parent_technique",
    "study_techniques",
    "technique_coverage",
]
