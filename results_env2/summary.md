# ENV2 Analysis Summary (A8a: P1 Detection, P2 False Alarms, Predictions 3 & 5)

- **Dataset verified**: 24 committed captures (6 attack + 2 benign-only per env E1/E2/E3); 114 raw capture files verified against `E1/E2/E3_SHA256SUMS.txt`.
- **Excluded captures recorded in `analysis_env2/RUNS.json`**: 17 (E1/E2/E3 aborted first attempts + smoke runs from `PLAN_ENV2.md` section 9).
- **Seed**: `20261201`; alpha = `0.05` (two-sided), Holm correction across scenarios.

## 1. P1 — Scenario Detection & Agreement with Predictions

Firing criterion: `>= 1` alert inside scenario window with `attribution == "attack"` and `designated_rule is True`.

### 1.1 Environment-level Prediction Agreement

| Env | Attack runs | All 29 scenarios agree (S1–S29) | Explicit 19 predictions agree (S11–S29) | Capture-level agree (/174) | Scenario Cohen's kappa |
|---|---:|---:|---:|---:|---:|
| E1 | 6 | 29/29 (100.0%) | 19/19 (100.0%) | 174/174 | 1.0000 |
| E2 | 6 | 29/29 (100.0%) | 19/19 (100.0%) | 174/174 | 1.0000 |
| E3 | 6 | 29/29 (100.0%) | 19/19 (100.0%) | 174/174 | 1.0000 |

### 1.2 Per-Scenario Detection Table (S1–S29)

| Scenario | Tech | Pred | E1 (95% CI) | E1 subnets | E2 (95% CI) | E2 subnets | E3 (95% CI) | E3 subnets | Fisher p | Holm p |
|---|---|---|---:|---|---:|---|---:|---|---:|---:|
| S1 | T1190 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S2 | T1110 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S3 | T1078 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S4 | T1212 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S5 | T1021 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S6 | T1070 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S7 | T1078 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S8 | T1041 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S9 | T1003.008 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S10 | N/A — composite of T1190, T1078, T1212, T1003.008, T1041 | yes* | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S11 | T1059 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S12 | T1552.001 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S13 | T1620 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S14 | T1055.008 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S15 | T1557.002 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S16 | T1485 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S17 | T1059.004 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S18 | T1053.003 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S19 | T1546.004 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S20 | T1098 | no | 0/6 [0.000, 0.459] | 172.30.0.0:0/2, 10.20.0.0:0/2, 172.25.0.0:0/2 | 0/6 [0.000, 0.459] | 172.18.0.0:0/2, 10.40.0.0:0/2, 172.28.0.0:0/2 | 0/6 [0.000, 0.459] | 172.19.0.0:0/2, 10.50.0.0:0/2, 172.29.0.0:0/2 | 1 | 1 |
| S21 | T1548.001 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S22 | T1020 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S23 | T1098.004 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S24 | T1083 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S25 | T1059 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S26 | T1564.001 | no | 0/6 [0.000, 0.459] | 172.30.0.0:0/2, 10.20.0.0:0/2, 172.25.0.0:0/2 | 0/6 [0.000, 0.459] | 172.18.0.0:0/2, 10.40.0.0:0/2, 172.28.0.0:0/2 | 0/6 [0.000, 0.459] | 172.19.0.0:0/2, 10.50.0.0:0/2, 172.29.0.0:0/2 | 1 | 1 |
| S27 | T1132 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S28 | T1070 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |
| S29 | T1611 | yes | 6/6 [0.541, 1.000] | 172.30.0.0:2/2, 10.20.0.0:2/2, 172.25.0.0:2/2 | 6/6 [0.541, 1.000] | 172.18.0.0:2/2, 10.40.0.0:2/2, 172.28.0.0:2/2 | 6/6 [0.541, 1.000] | 172.19.0.0:2/2, 10.50.0.0:2/2, 172.29.0.0:2/2 | 1 | 1 |

`*` `S1–S10` carry no `expected_alert` field in `eval/ground_truth.json` (unchanged from frozen E1), and all 10 are designed to alert; `S11–S29` carry explicit `expected_alert` predictions.

## 2. P2 — Benign-Only False Alarms

- **Primary rate denominator**: `baseline1_results.json:benign_minutes` (`60.0 min = 1.00 h` per benign-only capture, `2.00 h` per environment).
- **Secondary per-1,000-benign-action denominator**: Count entries in benign_actions.jsonl whose 'action' field is not in {'pause', 'resume'}.
- **Unit and intervals**: unit is `captures` (`n = 2` benign-only captures per environment). Each capture's rate and the **range across the two captures** are reported as the main figures; the pooled Poisson interval is kept alongside and labelled **within-capture Poisson interval (ignores capture-to-capture variation)**.
- Every alert in benign-only captures counts in **Total**, with **Container**, **Host**, **Infrastructure** (clause breakdown), and **Non-Infrastructure** reported alongside.

### 2.1 Per-Capture Benign-Only Summary

| Env | Run ID | Duration (min) | Benign actions | Action span (min) | Total alerts | Rate (/h) | Rate (/1k actions) | Container | Host | Infrastructure | Non-Infra |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| E1 | 20261119T150140Z | 60.0 | 817 | 58.17 | 286 | 286.0 | 350.1 | 28 | 258 | 0 | 286 |
| E1 | 20261119T161621Z | 60.0 | 1235 | 56.68 | 434 | 434.0 | 351.4 | 46 | 388 | 0 | 434 |
| E2 | 20261129T183034Z | 60.0 | 1686 | 59.88 | 568 | 568.0 | 336.9 | 60 | 508 | 0 | 568 |
| E2 | 20261129T193303Z | 60.0 | 1680 | 59.88 | 570 | 570.0 | 339.3 | 59 | 511 | 0 | 570 |
| E3 | 20261130T201906Z | 60.0 | 1669 | 59.95 | 21043 | 21043.0 | 12608.1 | 1884 | 19159 | 20590 | 453 |
| E3 | 20261130T212449Z | 60.0 | 1676 | 59.98 | 21117 | 21117.0 | 12599.6 | 2014 | 19103 | 20620 | 497 |

### 2.2 Per-Rule & Environment Benign-Only Breakdown (2.0 h per env)

| Env | Rule (`title`) | Total | Pooled (/h) | Per-capture (/h) [capture range] | Within-capture Poisson 95% CI (/h; ignores capture-to-capture variation) | Pooled (/1k act) | Per-capture (/1k act) [capture range] | Container | Host | Infra total (cont/host; clauses) | Non-Infra |
|---|---|---:|---:|---|---|---:|---|---:|---:|---|---:|
| E1 | Unexpected UDP Traffic | 683 | 341.5 | 272.0, 411.0 [272.0–411.0] | [316.4, 368.1] | 332.8 | 332.9, 332.8 [332.8–332.9] | 37 | 646 | 0 (0/0; -) | 683 |
| E1 | Launch Package Management Process in Container | 37 | 18.5 | 14.0, 23.0 [14.0–23.0] | [13.0, 25.5] | 18.0 | 17.1, 18.6 [17.1–18.6] | 37 | 0 | 0 (0/0; -) | 37 |
| E1 | **TOTAL** | 720 | 360.0 | 286.0, 434.0 [286.0–434.0] | [334.2, 387.3] | 350.9 | 350.1, 351.4 [350.1–351.4] | 74 | 646 | 0 (0/0; -) | 720 |
| E2 | Unexpected UDP Traffic | 1075 | 537.5 | 536.0, 539.0 [536.0–539.0] | [505.8, 570.6] | 319.4 | 317.9, 320.8 [317.9–320.8] | 59 | 1016 | 0 (0/0; -) | 1075 |
| E2 | Launch Package Management Process in Container | 60 | 30.0 | 30.0, 30.0 [30.0–30.0] | [22.9, 38.6] | 17.8 | 17.8, 17.9 [17.8–17.9] | 60 | 0 | 0 (0/0; -) | 60 |
| E2 | Write below etc | 3 | 1.5 | 2.0, 1.0 [1.0–2.0] | [0.3, 4.4] | 0.9 | 1.2, 0.6 [0.6–1.2] | 0 | 3 | 0 (0/0; -) | 3 |
| E2 | **TOTAL** | 1138 | 569.0 | 568.0, 570.0 [568.0–570.0] | [536.4, 603.0] | 338.1 | 336.9, 339.3 [336.9–339.3] | 119 | 1019 | 0 (0/0; -) | 1138 |
| E3 | Change thread namespace | 39375 | 19687.5 | 19674.0, 19701.0 [19674.0–19701.0] | [19493.5, 19882.9] | 11771.3 | 11787.9, 11754.8 [11754.8–11787.9] | 1944 | 37431 | 39375 (1944/37431; runtime_process:39375) | 0 |
| E3 | SentinelMesh Unexpected Outbound Connection | 1835 | 917.5 | 916.0, 919.0 [916.0–919.0] | [876.0, 960.5] | 548.6 | 548.8, 548.3 [548.3–548.8] | 1835 | 0 | 1835 (1835/0; gateway_dns:1835) | 0 |
| E3 | Unexpected UDP Traffic | 890 | 445.0 | 423.0, 467.0 [423.0–467.0] | [416.2, 475.2] | 266.1 | 253.4, 278.6 [253.4–278.6] | 59 | 831 | 0 (0/0; -) | 890 |
| E3 | Launch Package Management Process in Container | 60 | 30.0 | 30.0, 30.0 [30.0–30.0] | [22.9, 38.6] | 17.9 | 18.0, 17.9 [17.9–18.0] | 60 | 0 | 0 (0/0; -) | 60 |
| E3 | **TOTAL** | 42160 | 21080.0 | 21043.0, 21117.0 [21043.0–21117.0] | [20879.3, 21282.2] | 12603.9 | 12608.1, 12599.6 [12599.6–12608.1] | 3898 | 38262 | 41210 (3779/37431; gateway_dns:1835, runtime_process:39375) | 950 |

### 2.3 Non-Scenario Alerts in Attack Captures (18 runs)

| Env | Run ID | Subnet | Total | Attack | Non-scenario | Benign (C/H) | Collateral (C/H) | Unattributed (C/H) | Infra (C/H; clauses) |
|---|---|---|---:|---:|---:|---|---|---|---|
| E1 | 20261119T132542Z | 172.30.0.0/16 | 157 | 67 | 90 | 69 (8/61) | 11 (9/2) | 2 (0/2) | 8 (0/8; runtime_process:8) |
| E1 | 20261119T133905Z | 172.30.0.0/16 | 183 | 86 | 97 | 76 (8/68) | 11 (9/2) | 2 (0/2) | 8 (0/8; runtime_process:8) |
| E1 | 20261119T135142Z | 10.20.0.0/16 | 172 | 87 | 85 | 64 (8/56) | 11 (9/2) | 2 (0/2) | 8 (0/8; runtime_process:8) |
| E1 | 20261119T140512Z | 10.20.0.0/16 | 190 | 87 | 103 | 82 (8/74) | 11 (9/2) | 2 (0/2) | 8 (0/8; runtime_process:8) |
| E1 | 20261119T141841Z | 172.25.0.0/16 | 180 | 87 | 93 | 72 (8/64) | 11 (9/2) | 2 (0/2) | 8 (0/8; runtime_process:8) |
| E1 | 20261119T143139Z | 172.25.0.0/16 | 158 | 89 | 69 | 48 (6/42) | 11 (9/2) | 2 (0/2) | 8 (0/8; runtime_process:8) |
| E2 | 20261129T172449Z | 172.18.0.0/16 | 148 | 66 | 82 | 67 (8/59) | 9 (9/0) | 2 (0/2) | 4 (0/4; runtime_process:4) |
| E2 | 20261129T173530Z | 172.18.0.0/16 | 160 | 68 | 92 | 77 (8/69) | 9 (9/0) | 2 (0/2) | 4 (0/4; runtime_process:4) |
| E2 | 20261129T174805Z | 10.40.0.0/16 | 151 | 68 | 83 | 68 (8/60) | 9 (9/0) | 2 (0/2) | 4 (0/4; runtime_process:4) |
| E2 | 20261129T175843Z | 10.40.0.0/16 | 175 | 70 | 105 | 75 (8/67) | 9 (9/0) | 17 (0/17) | 4 (0/4; runtime_process:4) |
| E2 | 20261129T180945Z | 172.28.0.0/16 | 161 | 68 | 93 | 77 (8/69) | 9 (9/0) | 3 (0/3) | 4 (0/4; runtime_process:4) |
| E2 | 20261129T182020Z | 172.28.0.0/16 | 154 | 67 | 87 | 71 (8/63) | 10 (10/0) | 2 (0/2) | 4 (0/4; runtime_process:4) |
| E3 | 20261130T185926Z | 172.19.0.0/16 | 3029 | 86 | 2943 | 58 (8/50) | 10 (10/0) | 0 (0/0) | 2875 (537/2338; gateway_dns:123, runtime_process:2752) |
| E3 | 20261130T191443Z | 172.19.0.0/16 | 3039 | 89 | 2950 | 57 (8/49) | 9 (9/0) | 0 (0/0) | 2884 (510/2374; gateway_dns:123, runtime_process:2761) |
| E3 | 20261130T192801Z | 10.50.0.0/16 | 3039 | 88 | 2951 | 60 (8/52) | 10 (10/0) | 0 (0/0) | 2881 (354/2527; gateway_dns:129, runtime_process:2752) |
| E3 | 20261130T194049Z | 10.50.0.0/16 | 3009 | 86 | 2923 | 72 (8/64) | 10 (10/0) | 0 (0/0) | 2841 (395/2446; gateway_dns:125, runtime_process:2716) |
| E3 | 20261130T195343Z | 172.29.0.0/16 | 3035 | 86 | 2949 | 61 (8/53) | 10 (10/0) | 0 (0/0) | 2878 (360/2518; gateway_dns:126, runtime_process:2752) |
| E3 | 20261130T200636Z | 172.29.0.0/16 | 3033 | 86 | 2947 | 69 (8/61) | 10 (10/0) | 0 (0/0) | 2868 (242/2626; gateway_dns:125, runtime_process:2743) |
| **E1** | **ENV TOTAL (6 runs)** | - | **1040** | **503** | **537** | **411** (46/365) | **66** (54/12) | **12** (0/12) | **48** (0/48; runtime_process:48) |
| **E2** | **ENV TOTAL (6 runs)** | - | **949** | **407** | **542** | **435** (48/387) | **55** (55/0) | **28** (0/28) | **24** (0/24; runtime_process:24) |
| **E3** | **ENV TOTAL (6 runs)** | - | **18184** | **521** | **17663** | **377** (48/329) | **59** (59/0) | **0** (0/0) | **17227** (2398/14829; gateway_dns:751, runtime_process:16476) |

## 3. Predictions 3 & 5

### 3.1 Prediction 3 — Verdict: `partially_held`
- Partially held (1 of 3 predicted categories): package-management ('Launch Package Management Process in Container') raised 37, 60, and 60 false alarms in E1, E2, and E3 benign-only captures respectively (18.5, 30.0, and 30.0/h). Shell rules (0 in E1/E2/E3) and network-tool rules (0 in E1/E2/E3) raised no false alarms because routine_docker_exec runs non-interactively (proc.tty==0) and the benign workload invokes curl/apk rather than nmap/nc/tcpdump. Meanwhile, the unanticipated protocol rule 'Unexpected UDP Traffic' dominated workload FPs (683, 1,075, and 890 in benign-only runs), and E3 Podman generated infrastructure alerts ('Change thread namespace' and Aardvark-dns 'SentinelMesh Unexpected Outbound Connection').

| Category | Rules included | E1 benign-only | E2 benign-only | E3 benign-only |
|---|---|---:|---:|---:|
| shell | `Terminal shell in container`, `Run shell untrusted`, `Web Server Spawned Shell`, `Reverse Shell from Web Server`, `Modify Shell Configuration File`, `Delete or rename shell history` | 0 | 0 | 0 |
| package_management | `Launch Package Management Process in Container`, `Update Package Repository` | 37 | 60 | 60 |
| network_tool | `Launch Suspicious Network Tool in Container`, `Launch Suspicious Network Tool on Host`, `Network Tool Executed During NPM Package Install`, `Netcat Remote Code Execution in Container`, `Netcat/Socat Remote Code Execution on Host` | 0 | 0 | 0 |
| companion (non-tool net/egress) | `Unexpected UDP Traffic` | 683 | 1075 | 890 |
| companion (non-tool net/egress) | `SentinelMesh Unexpected Outbound Connection` | 0 | 0 | 1835 |

### 3.2 Prediction 5 — Within-env: `held`, Between-env diff observed: `False`
- Within-environment prediction held: detection was 100% identical across all 3 subnets in every environment (27/29 scenarios fired 2/2 per subnet; S20 and S26 fired 0/2 per subnet; all within-env exact Fisher p = 1.0). Between-environment detection did not differ: every scenario S1-S29 had the exact same detection rate in E1, E2, and E3 (27 at 6/6, S20 and S26 at 0/6; min exact Fisher p = 1.0, Holm-adjusted p = 1.0). Because E3 ran rootful Podman (no rootless Podman or k3s), runtime differences surfaced in infrastructure alert overhead ('Change thread namespace' on crun, Aardvark-dns gateway DNS lookups on S8/S10) rather than binary scenario detection failures.

## 4. Sensitivity Check (Without E1 Run `20261119T143139Z`)
- Detection rates (27/29 at 100%, S20 and S26 at 0%), prediction agreement (29/29 = 100%), between-env Fisher/Holm p-values (all 1.0), and P2 benign-only false-alarm rates are completely unchanged. Only the E1 denominator shifts from 6 to 5 (widening 100% Clopper-Pearson CI lower bound from 0.5407 to 0.4782) and E1 mean benign alerts per attack run rises from 68.50 to 72.60 because the paused tail had fewer benign actions.
- E1 attack-run non-scenario alerts without `20261119T143139Z` (5 runs vs 6): benign=363 (mean 72.60/run vs 68.50/run), collateral=55 (was 66), unattributed=10 (was 12), infrastructure=40 (was 48).
