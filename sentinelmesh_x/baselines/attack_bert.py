"""ATTACK-BERT dense retriever baseline using sentence-transformers."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Sequence, Union

import numpy as np
from sentence_transformers import SentenceTransformer

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ATTACK_BERT_DIR = _REPO_ROOT / "models" / "attack-bert"


class AttackBertRetriever:
    """Normalised cosine-similarity retriever backed by local basel/ATTACK-BERT weights."""

    def __init__(
        self,
        texts: Sequence[str],
        ids: Sequence[str],
        model_path: Optional[Union[str, Path]] = None,
        device: str = "cpu",
        batch_size: int = 32,
    ) -> None:
        if len(texts) != len(ids):
            raise ValueError(f"texts ({len(texts)}) and ids ({len(ids)}) must have equal length")
        path = Path(model_path) if model_path is not None else DEFAULT_ATTACK_BERT_DIR
        if not path.exists():
            raise FileNotFoundError(
                f"Missing ATTACK-BERT model directory at {path}; run tools/fetch_baseline_models.py first"
            )
        self.model_path = path
        self.model = SentenceTransformer(str(path), device=device, local_files_only=True)
        self.max_seq_length = int(self.model.max_seq_length)
        self.ids: List[str] = [str(i) for i in ids]
        self.batch_size = batch_size
        if texts:
            self.embeddings = self._encode(texts)
        else:
            dim = self.model.get_sentence_embedding_dimension()
            self.embeddings = np.zeros((0, int(dim)), dtype=np.float32)

    def _encode(self, items: Sequence[str]) -> np.ndarray:
        vecs = self.model.encode(
            list(items),
            batch_size=self.batch_size,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False,
        )
        arr = np.asarray(vecs, dtype=np.float32)
        if arr.ndim == 1:
            arr = arr.reshape(1, -1)
        return arr

    def encode_query(self, query: str) -> np.ndarray:
        """Return a unit-normalised embedding vector for `query`."""
        return self._encode([query])[0]

    def cosine(self, text_a: str, text_b: str) -> float:
        """Return cosine similarity between two texts."""
        embs = self._encode([text_a, text_b])
        return float(embs[0] @ embs[1])

    def scores(self, query: str) -> np.ndarray:
        """Return cosine similarity scores aligned with `self.ids`."""
        if not len(self.ids):
            return np.zeros((0,), dtype=np.float32)
        qvec = self.encode_query(query)
        return self.embeddings @ qvec

    def rank(self, query: str) -> List[str]:
        """Return `ids` ordered best-first by cosine similarity to `query`."""
        sims = self.scores(query)
        order = np.argsort(-sims, kind="stable")
        return [self.ids[int(i)] for i in order]
