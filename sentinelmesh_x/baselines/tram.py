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

DEFAULT_WINDOW_WORDS = 13
DEFAULT_WINDOW_STRIDE = 5
DEFAULT_WINDOW_BATCH_SIZE = 10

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


def create_subsequences(
    document: str,
    n: int = DEFAULT_WINDOW_WORDS,
    stride: int = DEFAULT_WINDOW_STRIDE,
) -> List[str]:
    """Split `document` into `n`-word subsequences stepped by `stride` words.

    Queries shorter than (or equal to) `n` words produce a single subsequence.
    """
    words = str(document).split()
    if len(words) <= n:
        return [" ".join(words)]
    return [" ".join(words[i : i + n]) for i in range(0, len(words), stride)]


class TramClassifier:
    """Multi-label SciBERT ATT&CK classifier loaded from local TRAM weights on CPU."""

    def __init__(
        self,
        model_dir: Optional[Union[str, Path]] = None,
        tokenizer_dir: Optional[Union[str, Path]] = None,
        max_length: int = 512,
        window_n: int = DEFAULT_WINDOW_WORDS,
        window_stride: int = DEFAULT_WINDOW_STRIDE,
        window_batch_size: int = DEFAULT_WINDOW_BATCH_SIZE,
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
        self.window_n = int(window_n)
        self.window_stride = int(window_stride)
        self.window_batch_size = int(window_batch_size)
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

    def predict_scores_windowed(self, query: str) -> List[float]:
        """Return max sigmoid score per technique across n-word overlapping subsequences."""
        subsequences = create_subsequences(query, n=self.window_n, stride=self.window_stride)
        tokenized = self.tokenizer(
            subsequences,
            return_tensors="pt",
            padding="max_length",
            truncation=True,
            max_length=self.max_length,
        ).input_ids
        pad_id = int(self.tokenizer.pad_token_id)
        max_probs: Optional[torch.Tensor] = None
        with torch.no_grad():
            for i in range(0, tokenized.shape[0], self.window_batch_size):
                x = tokenized[i : i + self.window_batch_size].to(self.device)
                attention_mask = x.ne(pad_id).to(dtype=torch.long)
                out = self.model(x, attention_mask=attention_mask)
                batch_max = out.logits.sigmoid().to("cpu").max(dim=0).values
                max_probs = batch_max if max_probs is None else torch.maximum(max_probs, batch_max)
        assert max_probs is not None
        return [float(p) for p in max_probs.tolist()]

    def predict_scores_whole(self, query: str) -> List[float]:
        """Return 50 sigmoid probabilities from whole-input classification on CPU."""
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
            probs = logits.sigmoid()[0].cpu().tolist()
        return [float(p) for p in probs]

    def predict_scores(self, query: str, windowed: bool = True) -> List[float]:
        """Return 50 sigmoid probabilities (`windowed=True` follows TRAM notebook)."""
        if windowed:
            return self.predict_scores_windowed(query)
        return self.predict_scores_whole(query)

    def rank(self, query: str, windowed: bool = True) -> List[Tuple[str, float]]:
        """Return all 50 `(technique, score)` pairs ordered best-first."""
        scores = self.predict_scores(query, windowed=windowed)
        pairs = list(zip(self.classes, scores))
        pairs.sort(key=lambda item: (-item[1], item[0]))
        return pairs

    def rank_whole(self, query: str) -> List[Tuple[str, float]]:
        """Reference whole-input ranking (single truncated forward pass)."""
        return self.rank(query, windowed=False)
