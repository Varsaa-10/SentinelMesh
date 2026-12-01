#!/usr/bin/env python3
"""Download and SHA-256-verify external comparison models into models/.

Writes sentinelmesh_x/baselines/MODELS.json (committed metadata + checksums;
models/ itself is gitignored).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple

import requests
from huggingface_hub import snapshot_download

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelmesh_x.baselines.attack_bert import AttackBertRetriever  # noqa: E402
from sentinelmesh_x.baselines.tram import TRAM_REPO, TRAM_REPO_COMMIT, TramClassifier  # noqa: E402

MODELS_DIR = REPO_ROOT / "models"
MANIFEST_PATH = REPO_ROOT / "sentinelmesh_x" / "baselines" / "MODELS.json"

ATTACK_BERT_REPO = "basel/ATTACK-BERT"
ATTACK_BERT_REV = "81e30f983a822c606825507b63ae318a6830a8a2"

SCIBERT_REPO = "allenai/scibert_scivocab_uncased"
SCIBERT_REV = "24f92d32b1bfb0bcaf9ab193ff3ad01e87732fc1"
SCIBERT_TOKENIZER_PATTERNS = [
    "config.json",
    "vocab.txt",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
]

TRAM_BASE_URL = "https://ctidtram.blob.core.windows.net/tram-models/multi-label-20230803/"
TRAM_FILES = ("config.json", "pytorch_model.bin")
TRAM_DATASET_URL = (
    f"https://raw.githubusercontent.com/center-for-threat-informed-defense/tram/"
    f"{TRAM_REPO_COMMIT}/data/tram2-data/multi_label.json"
)
TRAM_NOTEBOOK_URL = (
    f"https://raw.githubusercontent.com/center-for-threat-informed-defense/tram/"
    f"{TRAM_REPO_COMMIT}/user_notebooks/predict_multi_label.ipynb"
)

ATTACK_BERT_CHECK_PAIR: Tuple[str, str] = (
    "Execute SQL injection payload against web login form to extract user credentials.",
    "Exploit public-facing web application SQL vulnerability to dump authentication database.",
)

# Three sentences and ground-truth labels from CTID TRAM data/tram2-data/multi_label.json
TRAM_CHECK_EXAMPLES: List[Dict[str, Any]] = [
    {
        "sentence": "The malware is a DLL that is launched using rundll32.exe: \u201cC:\\Windows\\perfc.dat\u201d,#1 18",
        "labels": ["T1218.011"],
    },
    {
        "sentence": "Server service, which both enforces security policies and acts as the security package manager for the LSA This file extracts credentials from LSASS similar to Mimikatz.",
        "labels": ["T1003.001"],
    },
    {
        "sentence": "The following command will execute on the remote as the specified user: C:\\Windows\\system32\\wbem\\wmic.exe /node:\u201d<server name>\u201d /user:\u201d<username>\u201d",
        "labels": ["T1047"],
    },
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _clean_hf_cache_dir(target_dir: Path) -> None:
    cache_dir = target_dir / ".cache"
    if cache_dir.exists():
        shutil.rmtree(cache_dir)


def _download_hf_snapshot(
    repo_id: str,
    revision: str,
    target_dir: Path,
    allow_patterns: List[str] | None = None,
) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    kwargs: Dict[str, Any] = {
        "repo_id": repo_id,
        "revision": revision,
        "local_dir": str(target_dir),
        "ignore_patterns": [".git*", ".cache*"],
    }
    if allow_patterns is not None:
        kwargs["allow_patterns"] = allow_patterns
    snapshot_download(**kwargs)
    _clean_hf_cache_dir(target_dir)


def _download_url_file(url: str, dest: Path, timeout: float = 300.0) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with requests.get(url, stream=True, timeout=timeout) as resp:
        resp.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in resp.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    f.write(chunk)
    tmp.replace(dest)


def _collect_file_hashes(directory: Path) -> Dict[str, Dict[str, Any]]:
    records: Dict[str, Dict[str, Any]] = {}
    for p in sorted(directory.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(directory).as_posix()
        if rel.startswith(".cache/") or rel == ".gitattributes":
            continue
        records[rel] = {
            "sha256": _sha256_file(p),
            "size_bytes": p.stat().st_size,
        }
    return records


def _run_functional_checks(
    ab_dir: Path,
    tram_dir: Path,
    tok_dir: Path,
) -> Tuple[int, Dict[str, Any], Dict[str, Any]]:
    ab = AttackBertRetriever(["probe"], ["T0000"], model_path=ab_dir, device="cpu")
    ab_cos = ab.cosine(ATTACK_BERT_CHECK_PAIR[0], ATTACK_BERT_CHECK_PAIR[1])
    ab_check = {
        "sentence_a": ATTACK_BERT_CHECK_PAIR[0],
        "sentence_b": ATTACK_BERT_CHECK_PAIR[1],
        "cosine": round(ab_cos, 6),
    }

    tram = TramClassifier(model_dir=tram_dir, tokenizer_dir=tok_dir, max_length=512)
    tram_results: List[Dict[str, Any]] = []
    hits = 0
    for ex in TRAM_CHECK_EXAMPLES:
        ranked = tram.rank(ex["sentence"])
        top1_tech, top1_score = ranked[0]
        in_labels = top1_tech in ex["labels"]
        if in_labels:
            hits += 1
        tram_results.append(
            {
                "sentence": ex["sentence"],
                "labels": ex["labels"],
                "top1_prediction": top1_tech,
                "top1_score": round(float(top1_score), 6),
                "top3_predictions": [
                    {"technique": t, "score": round(float(s), 6)} for t, s in ranked[:3]
                ],
                "top1_in_labels": in_labels,
            }
        )
    if hits < 2:
        raise RuntimeError(
            f"TRAM functional check failed: only {hits}/3 top-1 predictions matched labels"
        )
    tram_check = {
        "source_dataset": TRAM_DATASET_URL,
        "hits": hits,
        "total": len(tram_results),
        "examples": tram_results,
    }
    return ab.max_seq_length, ab_check, tram_check


def verify_manifest(manifest_path: Path = MANIFEST_PATH, models_dir: Path = MODELS_DIR) -> Dict[str, Any]:
    """Verify every recorded file and SHA-256 in MODELS.json against disk."""
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for key, spec in manifest["models"].items():
        local_dir = REPO_ROOT / spec["local_dir"]
        if not local_dir.exists():
            raise FileNotFoundError(f"Missing model directory for {key}: {local_dir}")
        recorded = spec["files"]
        for rel, meta in recorded.items():
            fpath = local_dir / rel
            if not fpath.is_file():
                raise FileNotFoundError(f"Missing file for {key}: {fpath}")
            actual = _sha256_file(fpath)
            if actual != meta["sha256"]:
                raise RuntimeError(
                    f"SHA-256 mismatch for {key}/{rel}: expected {meta['sha256']}, got {actual}"
                )
    return manifest


def fetch_and_verify(
    models_dir: Path = MODELS_DIR,
    manifest_path: Path = MANIFEST_PATH,
    verify_only: bool = False,
    reuse_existing: bool = False,
) -> Dict[str, Any]:
    ab_dir = models_dir / "attack-bert"
    tram_dir = models_dir / "tram-multi-label"
    tok_dir = models_dir / "scibert-tokenizer"

    if verify_only:
        manifest = verify_manifest(manifest_path=manifest_path, models_dir=models_dir)
        max_len, ab_check, tram_check = _run_functional_checks(ab_dir, tram_dir, tok_dir)
        assert max_len == manifest["models"]["attack-bert"]["max_seq_length"]
        return manifest

    if not (reuse_existing and (ab_dir / "pytorch_model.bin").is_file()):
        print("[fetch] Downloading basel/ATTACK-BERT ...", flush=True)
        _download_hf_snapshot(ATTACK_BERT_REPO, ATTACK_BERT_REV, ab_dir)

    if not (reuse_existing and (tram_dir / "pytorch_model.bin").is_file() and (tram_dir / "config.json").is_file()):
        print("[fetch] Downloading CTID TRAM multi-label SciBERT ...", flush=True)
        for fname in TRAM_FILES:
            _download_url_file(TRAM_BASE_URL + fname, tram_dir / fname)

    if not (reuse_existing and (tok_dir / "vocab.txt").is_file() and (tok_dir / "config.json").is_file()):
        print("[fetch] Downloading allenai/scibert_scivocab_uncased tokenizer ...", flush=True)
        _download_hf_snapshot(
            SCIBERT_REPO,
            SCIBERT_REV,
            tok_dir,
            allow_patterns=SCIBERT_TOKENIZER_PATTERNS,
        )

    print("[fetch] Running functional checks & hashing files ...", flush=True)
    max_seq_len, ab_check, tram_check = _run_functional_checks(ab_dir, tram_dir, tok_dir)

    manifest: Dict[str, Any] = {
        "schema_version": 1,
        "models": {
            "attack-bert": {
                "source_type": "huggingface",
                "repo": ATTACK_BERT_REPO,
                "url": f"https://huggingface.co/{ATTACK_BERT_REPO}",
                "revision": ATTACK_BERT_REV,
                "license": "Apache-2.0",
                "local_dir": "models/attack-bert",
                "max_seq_length": max_seq_len,
                "files": _collect_file_hashes(ab_dir),
            },
            "tram-multi-label": {
                "source_type": "url",
                "source_url": TRAM_BASE_URL,
                "revision": "multi-label-20230803",
                "classes_source_repo": TRAM_REPO,
                "classes_source_commit": TRAM_REPO_COMMIT,
                "classes_source_notebook": TRAM_NOTEBOOK_URL,
                "license": "Apache-2.0",
                "local_dir": "models/tram-multi-label",
                "max_length": 512,
                "num_classes": 50,
                "files": _collect_file_hashes(tram_dir),
            },
            "scibert-tokenizer": {
                "source_type": "huggingface",
                "repo": SCIBERT_REPO,
                "url": f"https://huggingface.co/{SCIBERT_REPO}",
                "revision": SCIBERT_REV,
                "local_dir": "models/scibert-tokenizer",
                "files": _collect_file_hashes(tok_dir),
            },
        },
        "functional_checks": {
            "attack_bert": ab_check,
            "tram": tram_check,
        },
    }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print("[fetch] Verifying MODELS.json checksums against disk ...", flush=True)
    verify_manifest(manifest_path=manifest_path, models_dir=models_dir)
    print(
        f"[fetch] Verified {len(manifest['models']['attack-bert']['files'])} attack-bert, "
        f"{len(manifest['models']['tram-multi-label']['files'])} tram-multi-label, "
        f"{len(manifest['models']['scibert-tokenizer']['files'])} scibert-tokenizer files.",
        flush=True,
    )
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify existing models/ against sentinelmesh_x/baselines/MODELS.json without downloading.",
    )
    ap.add_argument(
        "--reuse-existing",
        action="store_true",
        help="Skip downloading if required files are already present, then regenerate & verify MODELS.json.",
    )
    args = ap.parse_args()
    fetch_and_verify(verify_only=args.verify_only, reuse_existing=args.reuse_existing)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
