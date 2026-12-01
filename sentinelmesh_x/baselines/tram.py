"""CTID TRAM multi-label SciBERT classifier baseline."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple, Union

import torch
from transformers import BertForSequenceClassification, BertTokenizer

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TRAM_MODEL_DIR = _REPO_ROOT / "models" / "tram-multi-label"
DEFAULT_SCIBERT_TOKENIZER_DIR = _REPO_ROOT / "models" / "scibert-tokenizer"

# Source: center-for-threat-informed-defense/tram, user_notebooks/predict_multi_label.ipynb
TRAM_REPO = "https://github.com/center-for-threat-informed-defense/tram"
TRAM_REPO_COMMIT = "f29793d8d665f7f552898696e00065ef24a29a20"

# Verbatim 50-entry CLASSES tuple from user_notebooks/predict_multi_label.ipynb
CLASSES = (
    'T1003.001', 'T1005', 'T1012', 'T1016', 'T1021.001', 'T1027',
    'T1033', 'T1036.005', 'T1041', 'T1047', 'T1053.005', 'T1055',
    'T1056.001', 'T1057', 'T1059.003', 'T1068', 'T1070.004',
    'T1071.001', 'T1072', 'T1074.001', 'T1078', 'T1082', 'T1083',
    'T1090', 'T1095', 'T1105', 'T1106', 'T1110', 'T1112', 'T1113',
    'T1140', 'T1190', 'T1204.002', 'T1210', 'T1218.011', 'T1219',
    'T1484.001', 'T1518.001', 'T1543.003', 'T1547.001', 'T1548.002',
    'T1552.001', 'T1557.001', 'T1562.001', 'T1564.001', 'T1566.001',
    'T1569.002', 'T1570', 'T1573.001', 'T1574.002'
)


class TramClassifier:
    """Multi-label SciBERT ATT&CK classifier loaded from local TRAM weights on CPU."""

    def __init__(
        self,
        model_dir: Optional[Union[str, Path]] = None,
        tokenizer_dir: Optional[Union[str, Path]] = None,
        max_length: int = 512,
    ) -> None:
        mdir = Path(model_dir) if model_dir is not None else DEFAULT_TRAM_MODEL_DIR
        tdir = Path(tokenizer_dir) if tokenizer_dir is not None else DEFAULT_SCIBERT_TOKENIZER_DIR
        if not mdir.exists():
            raise FileNotFoundError(
                f"Missing TRAM model directory at {mdir}; run tools/fetch_baseline_models.py first"
            )
        if not tdir.exists():
            raise FileNotFoundError(
                f"Missing SciBERT tokenizer directory at {tdir}; run tools/fetch_baseline_models.py first"
            )
        self.model_dir = mdir
        self.tokenizer_dir = tdir
        self.max_length = int(max_length)
        self.device = torch.device("cpu")
        self.model = BertForSequenceClassification.from_pretrained(
            str(mdir), local_files_only=True
        ).to(self.device)
        self.model.eval()
        self.tokenizer = BertTokenizer.from_pretrained(str(tdir), local_files_only=True)
        if len(CLASSES) != int(self.model.config.num_labels):
            raise ValueError(
                f"TRAM label count mismatch: CLASSES has {len(CLASSES)}, "
                f"model config has {self.model.config.num_labels}"
            )
        self.classes = CLASSES

    def predict_scores(self, query: str) -> List[float]:
        """Return 50 sigmoid probabilities aligned with `CLASSES` on CPU."""
        encoded = self.tokenizer(
            query,
            return_tensors="pt",
            padding=True,
            truncation=True,
            max_length=self.max_length,
        )
        encoded = {k: v.to(self.device) for k, v in encoded.items()}
        with torch.no_grad():
            logits = self.model(**encoded).logits
            probs = torch.sigmoid(logits)[0].cpu().tolist()
        return [float(p) for p in probs]

    def rank(self, query: str) -> List[Tuple[str, float]]:
        """Return all 50 `(technique, score)` pairs ordered best-first."""
        scores = self.predict_scores(query)
        pairs = list(zip(self.classes, scores))
        pairs.sort(key=lambda item: (-item[1], item[0]))
        return pairs
