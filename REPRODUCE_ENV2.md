# Reproducing the ENV2 Multi-Environment Results (`results_env2/`)

Everything in `results_env2/` (24 committed ENV2 captures across E1, E2, and E3: 18 attack captures and 6 benign-only captures, 114 raw checksummed files) runs deterministically on CPU once `models/` is on disk. No live containers, root privileges, or network access are required after model download.

---

## 1. Environment Setup

### 1.1 Python and Packages

- **Tested runtime:** `Python 3.13.2` (64-bit; `requirements-x.txt` also supports Python `3.12+`).
- **System tools:** `git` (with full repository history and tags `freeze-before-env2`, `f82808c`, and `env2-results-v1`) and POSIX `bash` (`/usr/bin/bash` on Linux/macOS, or Git Bash `C:\Program Files\Git\bin\bash.exe` on Windows).

Install the locked core packages from `requirements-lock.txt` first:

```bash
pip install -r requirements-lock.txt
```

Key pinned core packages in `requirements-lock.txt`:

| Package | Pinned Version |
|---|---|
| `numpy` | `2.5.4` |
| `scipy` | `1.18.1` |
| `scikit-learn` | `1.9.1` |
| `pandas` | `3.0.6` |
| `matplotlib` | `3.11.2` |
| `PyYAML` | `6.0.3` |
| `onnxruntime` | `1.31.0` |
| `pytest` | `9.2.0` |

Install the PyTorch / HuggingFace packages required by `tools/fetch_baseline_models.py`, `ATTACK-BERT`, and `TRAM` (tested versions):

```bash
pip install torch==2.7.0 transformers==5.24.1 sentence-transformers==6.3.0 huggingface-hub==2.5.0 requests==2.32.3
```

---

## 2. Baseline Models (`models/`)

The `models/` directory is gitignored (~880 MB total). Fetch all three external baseline models (`basel/ATTACK-BERT`, CTID `TRAM multi-label SciBERT`, and `allenai/scibert_scivocab_uncased` tokenizer) at their pinned revisions and verify every SHA-256 digest and functional check against committed `sentinelmesh_x/baselines/MODELS.json`:

```bash
python tools/fetch_baseline_models.py
```

| Local directory | Source / revision | Functional check |
|---|---|---|
| `models/attack-bert/` | Hugging Face `basel/ATTACK-BERT` @ `81e30f983a822c606825507b63ae318a6830a8a2` (`Apache-2.0`) | Cosine `0.719877` on SQLi pair |
| `models/tram-multi-label/` | `https://ctidtram.blob.core.windows.net/tram-models/multi-label-20230803/` (`50` classes, `max_length=512`, `Apache-2.0`) | `3/3` top-1 hits on CTID examples |
| `models/scibert-tokenizer/` | Hugging Face `allenai/scibert_scivocab_uncased` tokenizer @ `24f92d32b1bfb0bcaf9ab193ff3ad01e87732fc1` | Required by `TRAM` |

On an offline machine where `models/` is already populated, verify checksums and functional checks without downloading (`~23 s`):

```bash
python tools/fetch_baseline_models.py --verify-only
```

---

## 3. Pre-Run Knowledge & Raw-Capture Checks

Verify the frozen E1 detector knowledge hash before running the analysis scripts (`~0.3 s`):

```bash
python tools/knowledge_hash.py .
```

Expected output:

```text
9 detectors ['T1003.008', 'T1021', 'T1041', 'T1070', 'T1078', 'T1110', 'T1190', 'T1212'] ec31b0b93e551026427cdb558348a4a7a51e784ae4ddb9fabd817595419e51eb
```

Knowledge hashes checked automatically by `run_a8b1.py` / `run_a8b2.py` (equal at `freeze-before-env2` and `HEAD`):

| Knowledge Set | Rule Count | SHA-256 Checksum |
|---|---:|---|
| Frozen E1 lab detectors (`tools/knowledge_hash.py .`) | 9 | `ec31b0b93e551026427cdb558348a4a7a51e784ae4ddb9fabd817595419e51eb` |
| `K_ALL` (all rules, `tools/knowledge_hash.py` serialisation) | 105 | `28b39ee2bb66bccf36d41272cb1e5716754b1905daa5462a49a99c624e63fabc` |
| `K_ALL` (ATT&CK-tagged rules used by DAHR in P3/P4; 14 empty-technique stock rules omitted) | 91 | `38d1d3deff261b990d3b5fd94bc0e8b0bdfc4601ddcdee8b74f3bf4dcc230baa` |
| `K_DESIGNATED` (9 lab detectors + 19 section-3 stock rules) | 28 | `1bc818e8b774dc7dd0cd2f503cd09faf98e8a8c47cd59533a921b5b0b064a4f1` |

Every script also runs `analysis_env2.dataset.load_dataset(verify_checksums=True)`, which checks all `114` raw capture files against `eval/runs/E1_SHA256SUMS.txt`, `E2_SHA256SUMS.txt`, and `E3_SHA256SUMS.txt` before reading captures.

---

## 4. Exact Commands to Regenerate `results_env2/`

Run from the repository root in the order listed below. **Keep `SENTINELMESH_MINILM_ONNX` unset** (matching the committed P3 runs where `minilm_status.available = false`). Ordering between `run_a8a`, `run_a8b2`, and `run_a8c` must be preserved because `run_a8a` initializes `results_env2/summary.md` (Sections 1–4), `run_a8b2` appends Sections 5–7, and `run_a8c` appends Sections 8–11.

```bash
# Ensure MiniLM ONNX env var is unset (bash/zsh; omit or `Remove-Item Env:SENTINELMESH_MINILM_ONNX` on PowerShell)
unset SENTINELMESH_MINILM_ONNX

# 1. A8a: P1 detection, P2 false alarms, predictions 3 & 5 (~8 s)
#    Use `-m` (or PYTHONPATH=.) so the repo root is on sys.path.
python -m analysis_env2.run_a8a

# 2. A8b-1: P3/P4 inputs, KB verification, 3x3 rule-rebuild manifest checks (~1-2 min)
python analysis_env2/run_a8b1.py

# 3. A8b-2: P3 retrieval, P4 LOTO, Predictions 1 & 2 (~45 min cold CPU; ~3.8 min with warm caches)
python analysis_env2/run_a8b2.py

# 4. A8b-3: Descriptive P3 error analysis & T1610 constraint breakdown (~28 s)
python analysis_env2/p3_error_analysis.py

# 5. A8c: P5 gate, P6 calibration + reliability plot, P2 gate share, Prediction 4 (~5.5-8 min)
python analysis_env2/run_a8c.py

# 6. Figures 2-4 of the v6 manuscript
python analysis_env2/make_figures_v6.py results_env2 results_env2/figures
```

Optional test suite verifying all ENV2 analysis invariants (`26` tests, `~2 min`):

```bash
python -m pytest analysis_env2/ -v
```

### Expected Runtimes & Output Files

| Step | Command | Measured CPU Runtime | Generated Files in `results_env2/` |
|---|---|---:|---|
| Setup check | `python tools/fetch_baseline_models.py --verify-only` | `23.5 s` | Verifies `models/` vs `sentinelmesh_x/baselines/MODELS.json` |
| Hash check | `python tools/knowledge_hash.py .` | `0.3 s` | Prints `ec31b0b9...` |
| **1. A8a** | `python -m analysis_env2.run_a8a` | `7.6 s` | `P1_detection.{csv,json}`, `P2_false_alarms.{csv,json}`, `predictions_A8a.json`, `summary.md` (Sec. 1–4) |
| **2. A8b-1** | `python analysis_env2/run_a8b1.py` | `~110–130 s` | `A8b1_inputs_summary.{json,md}` (notes host `bash_executable` path) |
| **3. A8b-2** | `python analysis_env2/run_a8b2.py` | `2722 s` (`~45.4 min` cold CPU: P3 `2704.7 s`, P4 `17.6 s`; `229 s` with `--model-cache` + `--secondary-cache`) | `P3_metrics.{csv,json}`, `P3_paired_stats.{csv,json}`, `P3_per_scenario.{csv,json}`, `P3_cross_env_3x3.{csv,json}`, `P4_loto.{csv,json}`, `P4_per_technique.csv`, `predictions_A8b.json`, `summary.md` (Sec. 5–7) |
| **4. A8b-3** | `python analysis_env2/p3_error_analysis.py` | `27.8 s` | `P3_error_analysis.{json,md}` |
| **5. A8c** | `python analysis_env2/run_a8c.py` | `327.3 s` (`~5.5 min`; up to `~8.3 min` under contention) | `P5_gate.{csv,json}`, `P5_per_scenario.csv`, `P6_calibration.{csv,json}`, `P6_reliability_bins.csv`, `figures/P6_reliability.png`, `P2_gate_share.{csv,json}`, `predictions_A8c.json`, `summary.md` (Sec. 8–11) |
| **6. Figures v6** | `python analysis_env2/make_figures_v6.py results_env2 results_env2/figures` | `2.8 s` | `figures/fig2_false_alarms.{pdf,png}`, `figures/fig3_retrieval.{pdf,png}`, `figures/fig4_reliability.{pdf,png}` |
| Tests | `python -m pytest analysis_env2/ -v` | `123.8 s` (`~2.1 min`) | `26 passed` |

*Note on `run_a8b2.py` optional acceleration flags:* `--export-secondary-cache CACHE.pkl` / `--secondary-cache CACHE.pkl` caches the 3×3 bash rebuilds and `--model-cache MODELS.pkl` checkpoints unique ATTACK-BERT/TRAM query and corpus encodings without changing outputs.

---

## 5. Clean-Checkout Verification Notes (`env2-results-v1`)

All 32 files in `results_env2/` were regenerated from a clean `git clone` into a temporary directory (with pre-existing `results_env2/` removed before running):

- **26 of 32 files:** byte-for-byte identical (`P1_detection.{csv,json}`, `P2_false_alarms.{csv,json}`, `P2_gate_share.{csv,json}`, `P3_metrics.csv`, `P3_paired_stats.{csv,json}`, `P3_per_scenario.{csv,json}`, `P3_cross_env_3x3.{csv,json}`, `P3_error_analysis.{json,md}`, `P4_loto.csv`, `P4_per_technique.csv`, `P5_gate.csv`, `P5_per_scenario.csv`, `A8b1_inputs_summary.{json,md}`, `predictions_A8{a,b,c}.json`, `figures/P6_reliability.png`, `summary.md`).
- **2 timing-only differences (`metadata.elapsed_seconds`):**
  - `P3_metrics.json`: identical on every non-timing field (`elapsed_seconds`: `211.69` vs `2704.744`).
  - `P4_loto.json`: identical on every non-timing field (`elapsed_seconds`: `17.628` vs `17.589`).
- **4 IEEE-754 floating-point ULP differences (`<= 2.44e-13`) from `scikit-learn` L-BFGS logistic regression refits:**
  - `P5_gate.json` (`max_abs_diff = 5.11e-15` across float `mean_confidence` / `reproduction_check`; `0` route, count, CI, or string differences).
  - `P6_reliability_bins.csv` (`max_abs_diff = 5.11e-15` in bin `mean_conf` / `abs_gap`).
  - `P6_calibration.json` & `P6_calibration.csv` (`max_abs_diff = 2.44e-13` in logit-scale `intercept`/`slope`, `<= 5.11e-15` in `mean_conf`, `brier`, `ece10`).
- **Cross-platform note:** `A8b1_inputs_summary.json` / `.md` record `secondary_rule_verification.bash_executable`, which reflects the local `bash` path (`C:\Program Files\Git\bin\bash.exe` on Windows vs `/usr/bin/bash` on Linux).
