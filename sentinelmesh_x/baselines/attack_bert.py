"""ATTACK-BERT dense retriever baseline using sentence-transformers."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

import numpy as np
import torch
from sentence_transformers import SentenceTransformer

_REPO_ROOT = Path(__file__).resolve().parents[2]
_RAG_SRC = _REPO_ROOT / "rag_engine" / "src"
if str(_RAG_SRC) not in sys.path:
    sys.path.insert(0, str(_RAG_SRC))

from embeddings import DenseOnnxMiniLMChunkedEmbedder  # noqa: E402

DEFAULT_ATTACK_BERT_DIR = _REPO_ROOT / "models" / "attack-bert"
_EMBED_CACHE: Dict[Tuple[str, bool, str], np.ndarray] = {}


def dense_window_params() -> Dict[str, int]:
    """Read document windowing parameters directly from rag_engine/src/embeddings.py."""
    return {
        "max_len": int(DenseOnnxMiniLMChunkedEmbedder.max_len),
        "stride": int(DenseOnnxMiniLMChunkedEmbedder.stride),
        "batch": int(DenseOnnxMiniLMChunkedEmbedder.batch),
    }


class AttackBertRetriever:
    """Normalised cosine-similarity retriever backed by local basel/ATTACK-BERT weights."""

    def __init__(
        self,
        texts: Sequence[str],
        ids: Sequence[str],
        model_path: Optional[Union[str, Path]] = None,
        device: str = "cpu",
        batch_size: int = 32,
        windowed: bool = False,
        model: Optional[SentenceTransformer] = None,
    ) -> None:
        if len(texts) != len(ids):
            raise ValueError(f"texts ({len(texts)}) and ids ({len(ids)}) must have equal length")
        path = Path(model_path) if model_path is not None else DEFAULT_ATTACK_BERT_DIR
        if not path.exists():
            raise FileNotFoundError(
                f"Missing ATTACK-BERT model directory at {path}; run tools/fetch_baseline_models.py first"
            )
        self.model_path = path
        self.model = (
            model
            if model is not None
            else SentenceTransformer(str(path), device=device, local_files_only=True)
        )
        self.max_seq_length = int(self.model.max_seq_length)
        self.windowed = bool(windowed)
        win_cfg = dense_window_params()
        self.window_max_len = win_cfg["max_len"]
        self.window_stride = win_cfg["stride"]
        self.window_batch = win_cfg["batch"]
        self.ids: List[str] = [str(i) for i in ids]
        self.batch_size = batch_size
        self.embeddings = self._encode(texts, use_cache=True) if texts else np.zeros(
            (0, int(self.model.get_sentence_embedding_dimension())), dtype=np.float32
        )

    def _encode_plain(self, items: Sequence[str]) -> np.ndarray:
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

    def _encode_windowed_single(self, text: str) -> np.ndarray:
        enc = self.model.tokenizer(
            text or "",
            truncation=True,
            max_length=self.window_max_len,
            stride=self.window_stride,
            return_overflowing_tokens=True,
            padding=True,
            return_tensors="pt",
        )
        enc.pop("overflow_to_sample_mapping", None)
        n_wins = int(enc["input_ids"].shape[0])
        device = self.model.device
        win_vecs: List[np.ndarray] = []
        with torch.no_grad():
            for start in range(0, n_wins, self.window_batch):
                part = {k: v[start : start + self.window_batch].to(device) for k, v in enc.items()}
                emb = self.model.forward(part)["sentence_embedding"]
                win_vecs.append(emb.detach().cpu().numpy().astype(np.float32))
        stacked = np.concatenate(win_vecs, axis=0)
        mean_vec = stacked.mean(axis=0)
        norm = float(np.linalg.norm(mean_vec))
        return (mean_vec / max(norm, 1e-12)).astype(np.float32)

    def _encode(self, items: Sequence[str], use_cache: bool = False) -> np.ndarray:
        model_key = str(self.model_path.resolve())
        if not use_cache:
            if not self.windowed:
                return self._encode_plain(items)
            return np.vstack([self._encode_windowed_single(t) for t in items]).astype(np.float32)

        missing: List[str] = []
        seen_missing: set = set()
        for t in items:
            key = (model_key, self.windowed, t)
            if key not in _EMBED_CACHE and t not in seen_missing:
                seen_missing.add(t)
                missing.append(t)

        if missing:
            computed = (
                [self._encode_windowed_single(t) for t in missing]
                if self.windowed
                else self._encode_plain(missing)
            )
            for t, vec in zip(missing, computed):
                _EMBED_CACHE[(model_key, self.windowed, t)] = vec

        return np.vstack([_EMBED_CACHE[(model_key, self.windowed, t)] for t in items]).astype(
            np.float32
        )

    def encode_query(self, query: str) -> np.ndarray:
        """Return a unit-normalised embedding vector for `query`."""
        return self._encode([query], use_cache=False)[0]

    def cosine(self, text_a: str, text_b: str) -> float:
        """Return cosine similarity between two texts."""
        embs = self._encode([text_a, text_b], use_cache=False)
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
