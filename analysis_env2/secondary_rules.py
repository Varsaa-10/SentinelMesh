"""Secondary analysis rule-file rebuild, manifest hash check, and knowledge hashing."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from analysis_env2.dataset import LoadedDataset, LoadedRun, load_dataset
from analysis_env2.kb_builder import build_knowledge_sets

REPO_ROOT = Path(__file__).resolve().parent.parent

_RULE_SHA_RE = re.compile(r"^([0-9a-fA-F]{64})\s+(detection/falco-rules/[^\s]+)\s*$")
LAB_RULE_FILES: Tuple[str, ...] = (
    "detection/falco-rules/s05_db_access.yaml",
    "detection/falco-rules/s06_log_tamper.yaml",
    "detection/falco-rules/s08_exfiltration.yaml",
    "detection/falco-rules/s09_credential_access.yaml",
)


def subnet_to_prefix(subnet_cidr: str) -> str:
    """Convert CIDR like '172.30.0.0/16' to two-octet prefix '172.30' for set_subnet.sh."""
    ip_part = subnet_cidr.split("/", 1)[0]
    octets = ip_part.split(".")
    if len(octets) < 2:
        raise ValueError(f"Cannot extract two-octet prefix from subnet {subnet_cidr!r}")
    return f"{octets[0]}.{octets[1]}"


def find_bash_executable() -> Optional[str]:
    """Locate Git Bash (on Windows) or POSIX bash."""
    if platform.system() == "Windows":
        candidates = (
            Path("C:/Program Files/Git/bin/bash.exe"),
            Path("C:/Program Files/Git/usr/bin/bash.exe"),
            Path("C:/Program Files (x86)/Git/bin/bash.exe"),
        )
        for cand in candidates:
            if cand.exists():
                return str(cand)
    found = shutil.which("bash")
    return found


def parse_manifest_rule_hashes(manifest_text: str) -> Dict[str, str]:
    """Extract SHA-256 digests for `detection/falco-rules/*.yaml` from run_manifest.txt."""
    out: Dict[str, str] = {}
    for line in manifest_text.splitlines():
        m = _RULE_SHA_RE.match(line.strip())
        if m:
            out[m.group(2)] = m.group(1).lower()
    return out


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _extract_git_ref_to_dir(repo_root: Path, ref: str, dest: Path) -> None:
    res = subprocess.run(
        ["git", "archive", ref],
        cwd=str(repo_root),
        capture_output=True,
        check=True,
    )
    with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:*") as tf:
        tf.extractall(dest)


def _generate_knowledge_hashes_in_subprocess(target_root: Path) -> Dict[str, Any]:
    """Run frozen `generate_all` and `load_stock_falco_rules` cleanly in an isolated subprocess."""
    script = """
import json, sys
from pathlib import Path
repo_root = Path(sys.argv[1])
target_root = Path(sys.argv[2])
sys.path.insert(0, str(repo_root))
from analysis_env2.kb_builder import build_knowledge_sets
ks = build_knowledge_sets(target_root)
print(json.dumps({
    "LAB_9": {k: ks["summary_lab"][k] for k in ("num_rules", "techniques_covered_count", "unknown_leaves_count", "study25_covered_count", "sha256_tools_knowledge_hash", "sha256_non_empty_techniques")},
    "K_ALL": {k: ks["summary_k_all"][k] for k in ("num_rules", "techniques_covered_count", "unknown_leaves_count", "study25_covered_count", "sha256_tools_knowledge_hash", "sha256_non_empty_techniques")},
    "K_DESIGNATED": {k: ks["summary_k_designated"][k] for k in ("num_rules", "techniques_covered_count", "unknown_leaves_count", "study25_covered_count", "sha256_tools_knowledge_hash", "sha256_non_empty_techniques")},
}))
"""
    env = dict(os.environ)
    env["SENTINELMESH_ROOT"] = str(target_root)
    proc = subprocess.run(
        [sys.executable, "-c", script, str(REPO_ROOT), str(target_root)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def verify_freeze_before_env2_hashes(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    """Verify K_ALL and K_DESIGNATED hashes at `freeze-before-env2` vs HEAD."""
    head_ks = build_knowledge_sets(repo_root)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _extract_git_ref_to_dir(repo_root, "freeze-before-env2", tmp_path)
        freeze_hashes = _generate_knowledge_hashes_in_subprocess(tmp_path)

    return {
        "K_ALL": {
            "head_sha256_tools_format": head_ks["summary_k_all"]["sha256_tools_knowledge_hash"],
            "freeze_sha256_tools_format": freeze_hashes["K_ALL"]["sha256_tools_knowledge_hash"],
            "equal_tools_format": (
                head_ks["summary_k_all"]["sha256_tools_knowledge_hash"]
                == freeze_hashes["K_ALL"]["sha256_tools_knowledge_hash"]
            ),
            "head_sha256_non_empty_techs": head_ks["summary_k_all"]["sha256_non_empty_techniques"],
            "freeze_sha256_non_empty_techs": freeze_hashes["K_ALL"]["sha256_non_empty_techniques"],
            "equal_non_empty_techs": (
                head_ks["summary_k_all"]["sha256_non_empty_techniques"]
                == freeze_hashes["K_ALL"]["sha256_non_empty_techniques"]
            ),
        },
        "K_DESIGNATED": {
            "head_sha256_tools_format": head_ks["summary_k_designated"][
                "sha256_tools_knowledge_hash"
            ],
            "freeze_sha256_tools_format": freeze_hashes["K_DESIGNATED"][
                "sha256_tools_knowledge_hash"
            ],
            "equal_tools_format": (
                head_ks["summary_k_designated"]["sha256_tools_knowledge_hash"]
                == freeze_hashes["K_DESIGNATED"]["sha256_tools_knowledge_hash"]
            ),
            "head_sha256_non_empty_techs": head_ks["summary_k_designated"][
                "sha256_non_empty_techniques"
            ],
            "freeze_sha256_non_empty_techs": freeze_hashes["K_DESIGNATED"][
                "sha256_non_empty_techniques"
            ],
            "equal_non_empty_techs": (
                head_ks["summary_k_designated"]["sha256_non_empty_techniques"]
                == freeze_hashes["K_DESIGNATED"]["sha256_non_empty_techniques"]
            ),
        },
    }


def _collect_secondary_env_subnet_state(
    dataset: LoadedDataset,
    *,
    repo_root: Path = REPO_ROOT,
    bash_exe: Optional[str] = None,
    include_knowledge_objects: bool = False,
) -> Dict[str, Any]:
    """Extract HEAD once, rebuild lab rules for each (env, subnet), verify capture manifests, and generate knowledge."""
    bash = bash_exe or find_bash_executable()
    if not bash:
        raise RuntimeError("Git Bash / POSIX bash executable not found")

    attack_runs: List[LoadedRun] = [r for r in dataset.runs if r.run_type == "attack"]
    unique_combos: List[Tuple[str, str]] = []
    for r in attack_runs:
        key = (r.env, r.subnet)
        if key not in unique_combos:
            unique_combos.append(key)

    combo_results: Dict[Tuple[str, str], Dict[str, Any]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        _extract_git_ref_to_dir(repo_root, "HEAD", tmp_path)

        for env_id, subnet_cidr in unique_combos:
            prefix = subnet_to_prefix(subnet_cidr)
            cmd = f"./linux_run/set_env.sh {env_id} >/dev/null && ./linux_run/set_subnet.sh {prefix} >/dev/null"
            proc = subprocess.run(
                [bash, "-c", cmd],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"set_env/set_subnet failed for ({env_id}, {subnet_cidr}) "
                    f"rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
                )

            rule_hashes = {rel: _sha256_file(tmp_path / rel) for rel in LAB_RULE_FILES}
            ks = build_knowledge_sets(tmp_path)
            knowledge_hashes = {
                label: {
                    k: ks[sum_key][k]
                    for k in (
                        "num_rules",
                        "techniques_covered_count",
                        "unknown_leaves_count",
                        "study25_covered_count",
                        "sha256_tools_knowledge_hash",
                        "sha256_non_empty_techniques",
                    )
                }
                for label, sum_key in (
                    ("LAB_9", "summary_lab"),
                    ("K_ALL", "summary_k_all"),
                    ("K_DESIGNATED", "summary_k_designated"),
                )
            }
            entry: Dict[str, Any] = {
                "env": env_id,
                "subnet": subnet_cidr,
                "subnet_prefix": prefix,
                "rule_hashes": rule_hashes,
                "knowledge_hashes": knowledge_hashes,
            }
            if include_knowledge_objects:
                entry["dks_k_all"] = ks["dks_k_all"]
                entry["dks_k_all_non_empty"] = [d for d in ks["dks_k_all"] if d.technique]
                entry["dks_k_designated"] = [d for d in ks["dks_k_designated"] if d.technique]
            combo_results[(env_id, subnet_cidr)] = entry

    per_capture: List[Dict[str, Any]] = []
    mismatches = 0
    for r in attack_runs:
        manifest_hashes = parse_manifest_rule_hashes(r.manifest_text)
        rebuilt = combo_results[(r.env, r.subnet)]["rule_hashes"]
        file_checks: Dict[str, Any] = {}
        all_ok = True
        for rel in LAB_RULE_FILES:
            expected = manifest_hashes.get(rel)
            actual = rebuilt[rel]
            matched = expected == actual
            if not matched:
                all_ok = False
            file_checks[rel] = {"manifest": expected, "rebuilt": actual, "matched": matched}
        if not all_ok:
            mismatches += 1
        per_capture.append(
            {
                "run_id": r.run_id,
                "env": r.env,
                "subnet": r.subnet,
                "all_matched": all_ok,
                "files": file_checks,
            }
        )

    return {
        "bash_executable": bash,
        "attack_capture_count": len(attack_runs),
        "all_captures_matched": mismatches == 0 and len(per_capture) == 18,
        "mismatch_capture_count": mismatches,
        "per_capture": per_capture,
        "combo_map": combo_results,
    }


def rebuild_and_verify_secondary_rules(
    dataset: Optional[LoadedDataset] = None,
    *,
    repo_root: Path = REPO_ROOT,
    bash_exe: Optional[str] = None,
) -> Dict[str, Any]:
    """Rebuild lab rules in an isolated temp tree for every (env, subnet), verify all 18 attack
    capture manifests, and generate frozen knowledge + SHA-256 hashes per (env, subnet).
    """
    if dataset is None:
        dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    state = _collect_secondary_env_subnet_state(
        dataset,
        repo_root=repo_root,
        bash_exe=bash_exe,
        include_knowledge_objects=False,
    )
    combo_map = state.pop("combo_map")
    state["by_env_subnet"] = list(combo_map.values())
    return state


def build_secondary_knowledge_sets(
    dataset: Optional[LoadedDataset] = None,
    *,
    repo_root: Path = REPO_ROOT,
    bash_exe: Optional[str] = None,
) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Return regenerated knowledge objects and verified hashes keyed by `(env, subnet)`."""
    if dataset is None:
        dataset = load_dataset(repo_root=repo_root, verify_checksums=True)
    state = _collect_secondary_env_subnet_state(
        dataset,
        repo_root=repo_root,
        bash_exe=bash_exe,
        include_knowledge_objects=True,
    )
    if not state["all_captures_matched"]:
        raise RuntimeError(
            f"Secondary rule manifest verification failed: {state['mismatch_capture_count']} capture mismatch(es)"
        )
    return state["combo_map"]
