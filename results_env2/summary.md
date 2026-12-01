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

## 5. P3 — Retrieval Performance (Track A & Track B)

- **Primary Track A query form**: `raw` (Matches manuscript Table 1 in sentinelmesh_x/experiments/m7_build_tables_figures.py:23 (form == 'raw', kb == 'auto', corpus == 'corpus_full').).
- **Track A knowledge (`K_ALL` main)**: `91` rules with ATT&CK technique mapped (`14` stock rules without ATT&CK tag excluded; SHA-256 `38d1d3deff261b990d3b5fd94bc0e8b0bdfc4601ddcdee8b74f3bf4dcc230baa`). Sensitivity `K_DESIGNATED`: `28` rules.
- **Row sets**: `PRIMARY` (`834` alerts: E1=`278`, E2=`276`, E3=`280`) main; `SECONDARY` (`1,431` alerts: E1=`503`, E2=`407`, E3=`521`) sensitivity.
- **Bootstrap & tests**: per-env 95% CIs via two-way cluster bootstrap (`capture x scenario`, `B=4000`, seed `20261201`); pooled 95% CIs via two-way cluster bootstrap (`env x scenario`, `B=4000`, seed `20261201`). Exact McNemar two-sided tests with Holm-Bonferroni correction across P3.
- **MiniLM ONNX status**: **not run** (SENTINELMESH_MINILM_ONNX is unset and no checksummed MiniLM ONNX model files (onnx/model.onnx, tokenizer.json) exist in repository.).
- **Rewrite normalizer finding**: `alert_normalizer.py` only covers `S1–S10` and misfired on `297/1083` `S11–S29` SECONDARY alerts (`64/504` in PRIMARY); `rewrite` results are therefore reported on `S1–S10` rows only.
- **`<NA>[N]` bracketed output artifact**: present in `250` SECONDARY alerts (`36` PRIMARY alerts); main results include them and sensitivity runs exclude them (`results_env2/P3_metrics.csv`).
- **TRAM class coverage**: `6/23` active PRIMARY techniques exact (`15/23` parent-level; `8` uncovered).

### 5.1 Main P3 Table (`PRIMARY`, Track A `raw` + `K_ALL` and Track B `indep` + `mitre`)

| Track | Form / KB | Method | Env | n | P@1 [95% CI] | R@3 | R@5 | MRR | nDCG@5 | McNemar p vs DAHR | Holm p (P3 main) |
|---|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| Track A | `raw` / `K_ALL` | `dahr` | E1 | 278 | 53.6% [33.3, 72.1] | 78.4% | 91.4% | 0.689 | 0.738 | - | - |
| Track A | `raw` / `K_ALL` | `dahr` | E2 | 276 | 47.8% [28.0, 66.4] | 63.0% | 84.8% | 0.616 | 0.658 | - | - |
| Track A | `raw` / `K_ALL` | `dahr` | E3 | 280 | 45.0% [25.2, 64.1] | 60.7% | 84.6% | 0.598 | 0.645 | - | - |
| Track A | `raw` / `K_ALL` | `dahr` | POOLED | 834 | 48.8% [28.8, 67.8] | 67.4% | 86.9% | 0.635 | 0.681 | - | - |
| Track A | `raw` / `K_ALL` | `bm25` | E1 | 278 | 59.0% [35.9, 79.2] | 70.9% | 82.7% | 0.690 | 0.706 | 0.2246 | 1.0000 |
| Track A | `raw` / `K_ALL` | `bm25` | E2 | 276 | 56.5% [32.4, 77.4] | 70.3% | 87.0% | 0.676 | 0.710 | 0.0549 | 0.7686 |
| Track A | `raw` / `K_ALL` | `bm25` | E3 | 280 | 59.3% [35.9, 79.8] | 71.1% | 86.1% | 0.690 | 0.716 | 0.0013 | 0.0292 |
| Track A | `raw` / `K_ALL` | `bm25` | POOLED | 834 | 58.3% [34.8, 78.4] | 70.7% | 85.3% | 0.685 | 0.711 | 0.0001 | 0.0039 |
| Track A | `raw` / `K_ALL` | `attack_bert` | E1 | 278 | 28.1% [11.2, 48.3] | 49.6% | 56.1% | 0.420 | 0.441 | 3.83e-08 | 1.30e-06 |
| Track A | `raw` / `K_ALL` | `attack_bert` | E2 | 276 | 28.3% [11.2, 48.6] | 50.0% | 55.8% | 0.422 | 0.440 | 1.23e-05 | 0.0004 |
| Track A | `raw` / `K_ALL` | `attack_bert` | E3 | 280 | 26.8% [10.1, 47.0] | 48.2% | 54.6% | 0.408 | 0.427 | 1.35e-05 | 0.0004 |
| Track A | `raw` / `K_ALL` | `attack_bert` | POOLED | 834 | 27.7% [10.6, 47.9] | 49.3% | 55.5% | 0.417 | 0.436 | 7.52e-17 | 3.53e-15 |
| Track A | `raw` / `K_ALL` | `attack_bert_windowed` | E1 | 278 | 31.3% [13.7, 50.9] | 46.0% | 57.2% | 0.436 | 0.449 | 4.69e-12 | 1.78e-10 |
| Track A | `raw` / `K_ALL` | `attack_bert_windowed` | E2 | 276 | 27.2% [10.3, 47.3] | 46.4% | 59.8% | 0.408 | 0.436 | 7.03e-11 | 2.53e-09 |
| Track A | `raw` / `K_ALL` | `attack_bert_windowed` | E3 | 280 | 31.1% [13.6, 51.4] | 43.9% | 63.2% | 0.432 | 0.467 | 7.24e-06 | 0.0002 |
| Track A | `raw` / `K_ALL` | `attack_bert_windowed` | POOLED | 834 | 29.9% [12.6, 49.3] | 45.4% | 60.1% | 0.425 | 0.451 | 7.64e-26 | 3.75e-24 |
| Track A | `raw` / `K_ALL` | `tram_exact_all` | E1 | 278 | 0.0% [0.0, 0.0] | 8.6% | 12.9% | 0.076 | 0.071 | 2.80e-45 | 1.54e-43 |
| Track A | `raw` / `K_ALL` | `tram_exact_all` | E2 | 276 | 0.0% [0.0, 0.0] | 8.7% | 13.0% | 0.076 | 0.072 | 3.67e-40 | 1.91e-38 |
| Track A | `raw` / `K_ALL` | `tram_exact_all` | E3 | 280 | 0.0% [0.0, 0.0] | 8.6% | 12.9% | 0.075 | 0.071 | 2.35e-38 | 1.18e-36 |
| Track A | `raw` / `K_ALL` | `tram_exact_all` | POOLED | 834 | 0.0% [0.0, 0.0] | 8.6% | 12.9% | 0.076 | 0.071 | 6.05e-123 | 3.39e-121 |
| Track A | `raw` / `K_ALL` | `tram_exact_covered` | E1 | 92 | 0.0% [0.0, 0.0] | 26.1% | 39.1% | 0.189 | 0.215 | 7.11e-15 | 3.13e-13 |
| Track A | `raw` / `K_ALL` | `tram_exact_covered` | E2 | 90 | 0.0% [0.0, 0.0] | 26.7% | 40.0% | 0.192 | 0.220 | 7.11e-15 | 3.13e-13 |
| Track A | `raw` / `K_ALL` | `tram_exact_covered` | E3 | 94 | 0.0% [0.0, 0.0] | 25.5% | 38.3% | 0.186 | 0.210 | 7.11e-15 | 3.13e-13 |
| Track A | `raw` / `K_ALL` | `tram_exact_covered` | POOLED | 276 | 0.0% [0.0, 0.0] | 26.1% | 39.1% | 0.189 | 0.215 | 8.97e-44 | 4.75e-42 |
| Track A | `raw` / `K_ALL` | `tram_parent_all` | E1 | 278 | 12.9% [0.0, 31.1] | 21.6% | 28.1% | 0.216 | 0.210 | 7.60e-19 | 3.65e-17 |
| Track A | `raw` / `K_ALL` | `tram_parent_all` | E2 | 276 | 13.0% [0.0, 31.2] | 23.2% | 28.3% | 0.221 | 0.212 | 3.39e-15 | 1.53e-13 |
| Track A | `raw` / `K_ALL` | `tram_parent_all` | E3 | 280 | 12.9% [0.0, 31.0] | 22.9% | 27.9% | 0.216 | 0.209 | 2.10e-13 | 8.41e-12 |
| Track A | `raw` / `K_ALL` | `tram_parent_all` | POOLED | 834 | 12.9% [0.0, 31.0] | 22.5% | 28.1% | 0.218 | 0.211 | 1.07e-44 | 5.76e-43 |
| Track A | `raw` / `K_ALL` | `tram_parent_covered` | E1 | 188 | 19.1% [0.0, 43.3] | 31.9% | 41.5% | 0.310 | 0.310 | 6.31e-07 | 2.08e-05 |
| Track A | `raw` / `K_ALL` | `tram_parent_covered` | E2 | 186 | 19.4% [0.0, 43.8] | 34.4% | 41.9% | 0.318 | 0.315 | 0.0003 | 0.0076 |
| Track A | `raw` / `K_ALL` | `tram_parent_covered` | E3 | 190 | 18.9% [0.0, 43.2] | 33.7% | 41.1% | 0.310 | 0.309 | 0.0029 | 0.0633 |
| Track A | `raw` / `K_ALL` | `tram_parent_covered` | POOLED | 564 | 19.1% [0.0, 43.2] | 33.3% | 41.5% | 0.313 | 0.311 | 7.71e-12 | 2.85e-10 |
| Track B | `indep` / `mitre` | `dahr` | E1 | 278 | 2.2% [0.0, 7.7] | 15.1% | 17.3% | 0.111 | 0.112 | - | - |
| Track B | `indep` / `mitre` | `dahr` | E2 | 276 | 2.2% [0.0, 7.7] | 15.2% | 17.4% | 0.113 | 0.112 | - | - |
| Track B | `indep` / `mitre` | `dahr` | E3 | 280 | 2.1% [0.0, 7.6] | 15.0% | 17.1% | 0.110 | 0.111 | - | - |
| Track B | `indep` / `mitre` | `dahr` | POOLED | 834 | 2.2% [0.0, 7.7] | 15.1% | 17.3% | 0.112 | 0.112 | - | - |
| Track B | `indep` / `mitre` | `bm25` | E1 | 278 | 2.2% [0.0, 7.7] | 19.4% | 19.4% | 0.126 | 0.128 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `bm25` | E2 | 276 | 2.2% [0.0, 7.7] | 19.6% | 19.6% | 0.128 | 0.129 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `bm25` | E3 | 280 | 2.1% [0.0, 7.6] | 19.3% | 19.3% | 0.126 | 0.127 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `bm25` | POOLED | 834 | 2.2% [0.0, 7.7] | 19.4% | 19.4% | 0.127 | 0.128 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `attack_bert` | E1 | 278 | 6.5% [0.0, 19.6] | 27.3% | 29.5% | 0.189 | 0.200 | 0.0227 | 0.4758 |
| Track B | `indep` / `mitre` | `attack_bert` | E2 | 276 | 9.4% [0.0, 27.1] | 26.1% | 32.6% | 0.208 | 0.226 | 0.0005 | 0.0128 |
| Track B | `indep` / `mitre` | `attack_bert` | E3 | 280 | 11.4% [0.0, 29.4] | 27.5% | 32.1% | 0.218 | 0.231 | 2.43e-05 | 0.0007 |
| Track B | `indep` / `mitre` | `attack_bert` | POOLED | 834 | 9.1% [0.0, 25.8] | 27.0% | 31.4% | 0.205 | 0.219 | 1.18e-09 | 4.13e-08 |
| Track B | `indep` / `mitre` | `attack_bert_windowed` | E1 | 278 | 21.6% [0.0, 43.8] | 28.1% | 28.1% | 0.273 | 0.257 | 2.73e-12 | 1.06e-10 |
| Track B | `indep` / `mitre` | `attack_bert_windowed` | E2 | 276 | 23.9% [2.5, 46.0] | 28.3% | 30.4% | 0.288 | 0.275 | 7.26e-14 | 2.97e-12 |
| Track B | `indep` / `mitre` | `attack_bert_windowed` | E3 | 280 | 25.7% [4.0, 47.4] | 30.0% | 32.1% | 0.301 | 0.292 | 1.85e-15 | 8.51e-14 |
| Track B | `indep` / `mitre` | `attack_bert_windowed` | POOLED | 834 | 23.7% [2.4, 45.7] | 28.8% | 30.2% | 0.288 | 0.275 | 1.65e-39 | 8.41e-38 |
| Track B | `indep` / `mitre` | `tram_exact_all` | E1 | 278 | 0.0% [0.0, 0.0] | 8.6% | 12.9% | 0.076 | 0.071 | 0.0312 | 0.6250 |
| Track B | `indep` / `mitre` | `tram_exact_all` | E2 | 276 | 0.0% [0.0, 0.0] | 8.7% | 13.0% | 0.076 | 0.072 | 0.0312 | 0.6250 |
| Track B | `indep` / `mitre` | `tram_exact_all` | E3 | 280 | 0.0% [0.0, 0.0] | 8.6% | 12.9% | 0.075 | 0.071 | 0.0312 | 0.6250 |
| Track B | `indep` / `mitre` | `tram_exact_all` | POOLED | 834 | 0.0% [0.0, 0.0] | 8.6% | 12.9% | 0.076 | 0.071 | 7.63e-06 | 0.0002 |
| Track B | `indep` / `mitre` | `tram_exact_covered` | E1 | 92 | 0.0% [0.0, 0.0] | 26.1% | 39.1% | 0.190 | 0.215 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_exact_covered` | E2 | 90 | 0.0% [0.0, 0.0] | 26.7% | 40.0% | 0.193 | 0.220 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_exact_covered` | E3 | 94 | 0.0% [0.0, 0.0] | 25.5% | 38.3% | 0.186 | 0.210 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_exact_covered` | POOLED | 276 | 0.0% [0.0, 0.0] | 26.1% | 39.1% | 0.189 | 0.215 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_parent_all` | E1 | 278 | 2.2% [0.0, 7.7] | 17.3% | 21.6% | 0.133 | 0.131 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_parent_all` | E2 | 276 | 2.2% [0.0, 7.9] | 17.4% | 21.7% | 0.134 | 0.132 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_parent_all` | E3 | 280 | 2.1% [0.0, 7.6] | 17.1% | 21.4% | 0.133 | 0.130 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_parent_all` | POOLED | 834 | 2.2% [0.0, 7.7] | 17.3% | 21.6% | 0.133 | 0.131 | 1.0000 | 1.0000 |
| Track B | `indep` / `mitre` | `tram_parent_covered` | E1 | 188 | 3.2% [0.0, 11.5] | 25.5% | 31.9% | 0.187 | 0.193 | 0.0312 | 0.6250 |
| Track B | `indep` / `mitre` | `tram_parent_covered` | E2 | 186 | 3.2% [0.0, 11.5] | 25.8% | 32.3% | 0.189 | 0.195 | 0.0312 | 0.6250 |
| Track B | `indep` / `mitre` | `tram_parent_covered` | E3 | 190 | 3.2% [0.0, 11.2] | 25.3% | 31.6% | 0.186 | 0.191 | 0.0312 | 0.6250 |
| Track B | `indep` / `mitre` | `tram_parent_covered` | POOLED | 564 | 3.2% [0.0, 11.5] | 25.5% | 31.9% | 0.187 | 0.193 | 7.63e-06 | 0.0002 |

### 5.1b Key Sensitivity Analyses (`POOLED` `dahr` & `bm25` across KB, Form, Filter & Row Set)

- **Finding (`K_ALL` vs `K_DESIGNATED`)**: Extending DAHR's field channel from `K_DESIGNATED` (`28` scenario-designated rules, POOLED `P@1 = 91.1%`) to `K_ALL` (`91` ATT&CK-tagged rules across 45 techniques, POOLED `P@1 = 48.8%`) introduces broad non-designated stock rules (notably `T1610` container rules scoring `0.92–0.94` on container alerts across unrelated scenarios), pulling `P@1` below text-only `bm25` (`58.3%`) while retaining `R@5 = 86.9%` (`91.2%` capture-matched).

| Row Set | Filter | Track | KB | Form | Method | n | P@1 [95% CI] | R@3 | R@5 | MRR | nDCG@5 |
|---|---|---|---|---|---|---:|---|---:|---:|---:|---:|
| PRIMARY | `all_rows` | Track A | `K_DESIGNATED` | `raw` | `dahr` | 834 | 91.1% [78.8, 98.7] | 97.1% | 98.6% | 0.945 | 0.954 |
| PRIMARY | `all_rows` | Track A | `K_DESIGNATED` | `raw` | `bm25` | 834 | 80.8% [63.1, 92.4] | 95.3% | 98.2% | 0.884 | 0.907 |
| PRIMARY | `all_rows` | Track A | `K_ALL` | `title_raw` | `dahr` | 834 | 51.8% [31.6, 71.0] | 77.7% | 91.0% | 0.663 | 0.717 |
| PRIMARY | `all_rows` | Track A | `K_ALL` | `title_raw` | `bm25` | 834 | 58.3% [37.2, 77.1] | 85.1% | 89.6% | 0.728 | 0.759 |
| PRIMARY | `s1_s10_only` | Track A | `K_ALL` | `rewrite` | `dahr` | 330 | 65.5% [41.6, 93.9] | 77.0% | 92.7% | 0.746 | 0.783 |
| PRIMARY | `s1_s10_only` | Track A | `K_ALL` | `rewrite` | `bm25` | 330 | 50.9% [21.2, 73.8] | 72.7% | 72.7% | 0.634 | 0.632 |
| PRIMARY | `without_bracket_na` | Track A | `K_ALL` | `raw` | `dahr` | 798 | 51.0% [30.9, 70.3] | 68.3% | 88.0% | 0.652 | 0.698 |
| PRIMARY | `without_bracket_na` | Track A | `K_ALL` | `raw` | `bm25` | 798 | 60.2% [36.4, 81.7] | 71.7% | 86.5% | 0.698 | 0.724 |
| PRIMARY | `without_bracket_na` | Track A | `K_ALL` | `title_raw` | `dahr` | 798 | 54.1% [33.6, 74.0] | 78.8% | 92.1% | 0.680 | 0.734 |
| PRIMARY | `without_bracket_na` | Track A | `K_ALL` | `title_raw` | `bm25` | 798 | 60.2% [38.4, 79.1] | 86.0% | 89.1% | 0.739 | 0.766 |
| SECONDARY | `all_rows` | Track A | `K_ALL` | `raw` | `dahr` | 1431 | 31.0% [15.4, 53.9] | 42.8% | 61.6% | 0.441 | 0.460 |
| SECONDARY | `all_rows` | Track A | `K_ALL` | `raw` | `bm25` | 1431 | 35.1% [19.5, 55.8] | 75.5% | 87.3% | 0.581 | 0.643 |
| SECONDARY | `without_bracket_na` | Track A | `K_ALL` | `raw` | `dahr` | 1181 | 37.5% [20.8, 56.7] | 50.4% | 72.7% | 0.512 | 0.548 |
| SECONDARY | `without_bracket_na` | Track A | `K_ALL` | `raw` | `bm25` | 1181 | 40.6% [22.2, 60.4] | 71.9% | 85.9% | 0.596 | 0.649 |
| SECONDARY | `all_rows` | Track A | `K_DESIGNATED` | `raw` | `dahr` | 1431 | 59.8% [42.2, 79.2] | 78.8% | 85.3% | 0.722 | 0.742 |
| SECONDARY | `all_rows` | Track A | `K_DESIGNATED` | `raw` | `bm25` | 1431 | 69.7% [49.4, 84.6] | 88.5% | 93.8% | 0.801 | 0.830 |
| SECONDARY | `all_rows` | Track B | `mitre` | `indep` | `dahr` | 1431 | 1.3% [0.0, 4.9] | 15.1% | 16.4% | 0.103 | 0.105 |
| SECONDARY | `all_rows` | Track B | `mitre` | `indep` | `bm25` | 1431 | 1.3% [0.0, 4.9] | 17.6% | 17.7% | 0.124 | 0.113 |

### 5.2 Per-Scenario `dahr` P@1 (`PRIMARY`, Track A `raw`/`K_ALL` & Track B `indep`/`mitre`)

| Scenario | Truth(s) | Primary n (E1/E2/E3/Tot) | Track A DAHR P@1 (E1 / E2 / E3 / Pooled) | Track B DAHR P@1 (E1 / E2 / E3 / Pooled) |
|---|---|---:|---|---|
| S1 | `T1190` | 6/6/6/18 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S2 | `T1110` | 12/12/12/36 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S3 | `T1078` | 6/6/6/18 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S4 | `T1212` | 6/6/6/18 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S5 | `T1021` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S6 | `T1070` | 6/6/6/18 | 100.0% / 0.0% / 0.0% / 33.3% | 0.0% / 0.0% / 0.0% / 0.0% |
| S7 | `T1078` | 12/12/12/36 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S8 | `T1041` | 14/10/16/40 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S9 | `T1003.008` | 6/6/6/18 | 100.0% / 0.0% / 0.0% / 33.3% | 0.0% / 0.0% / 0.0% / 0.0% |
| S10 | `T1003.008,T1041,T1078,T1190,T1212` | 36/38/36/110 | 66.7% / 47.4% / 50.0% / 54.5% | 0.0% / 0.0% / 0.0% / 0.0% |
| S11 | `T1059` | 6/6/6/18 | 100.0% / 100.0% / 50.0% / 83.3% | 0.0% / 0.0% / 0.0% / 0.0% |
| S12 | `T1552.001` | 12/12/12/36 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S13 | `T1620` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S14 | `T1055.008` | 6/6/6/18 | 0.0% / 0.0% / 50.0% / 16.7% | 0.0% / 0.0% / 0.0% / 0.0% |
| S15 | `T1557.002` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S16 | `T1485` | 30/30/30/90 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S17 | `T1059.004` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S18 | `T1053.003` | 24/24/24/72 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S19 | `T1546.004` | 12/12/12/36 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S20 | `T1098` | 0/0/0/0 | N/A / N/A / N/A / N/A | N/A / N/A / N/A / N/A |
| S21 | `T1548.001` | 6/6/6/18 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S22 | `T1020` | 6/6/6/18 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S23 | `T1098.004` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 100.0% / 100.0% / 100.0% / 100.0% |
| S24 | `T1083` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S25 | `T1059` | 6/6/6/18 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S26 | `T1564.001` | 0/0/0/0 | N/A / N/A / N/A / N/A | N/A / N/A / N/A / N/A |
| S27 | `T1132` | 12/12/12/36 | 100.0% / 100.0% / 100.0% / 100.0% | 0.0% / 0.0% / 0.0% / 0.0% |
| S28 | `T1070` | 12/12/12/36 | 41.7% / 50.0% / 0.0% / 30.6% | 0.0% / 0.0% / 0.0% / 0.0% |
| S29 | `T1611` | 6/6/6/18 | 0.0% / 0.0% / 0.0% / 0.0% | 0.0% / 0.0% / 0.0% / 0.0% |

### 5.3 Secondary Cross-Environment `3×3` Matrix (Track A `raw`, regenerated `(X, subnet)` `K_ALL` -> `Y` `PRIMARY`)

| Method | KB Env X \ Alert Env Y | E1 P@1 mean [min–max] | E2 P@1 mean [min–max] | E3 P@1 mean [min–max] |
|---|---|---|---|---|
| `dahr` | E1 | 53.6% [53.6%–53.6%] | 47.8% [47.8%–47.8%] | 45.0% [45.0%–45.0%] |
| `dahr` | E2 | 49.3% [49.3%–49.3%] | 54.3% [54.3%–54.3%] | 47.1% [47.1%–47.1%] |
| `dahr` | E3 | 49.3% [49.3%–49.3%] | 50.0% [50.0%–50.0%] | 51.4% [51.4%–51.4%] |
| `bm25` | E1 | 59.0% [59.0%–59.0%] | 56.5% [56.5%–56.5%] | 59.3% [59.3%–59.3%] |
| `bm25` | E2 | 56.8% [56.8%–56.8%] | 58.7% [58.7%–58.7%] | 59.3% [59.3%–59.3%] |
| `bm25` | E3 | 56.8% [56.8%–56.8%] | 56.5% [56.5%–56.5%] | 61.4% [61.4%–61.4%] |

**Capture-matched diagonal** (each capture scored using its own deployed `(env, subnet)` rule set):

| Method | Env | n | P@1 [95% CI] | R@5 | MRR | nDCG@5 |
|---|---|---:|---|---:|---:|---:|
| `dahr` | E1 | 278 | 53.6% [33.3, 72.1] | 91.4% | 0.689 | 0.738 |
| `dahr` | E2 | 276 | 54.3% [34.2, 72.5] | 91.3% | 0.693 | 0.740 |
| `dahr` | E3 | 280 | 51.4% [31.1, 70.8] | 91.1% | 0.676 | 0.728 |
| `dahr` | POOLED | 834 | 53.1% [33.1, 71.6] | 91.2% | 0.686 | 0.735 |
| `bm25` | E1 | 278 | 59.0% [35.9, 79.2] | 82.7% | 0.690 | 0.706 |
| `bm25` | E2 | 276 | 58.7% [35.2, 79.0] | 87.0% | 0.690 | 0.720 |
| `bm25` | E3 | 280 | 61.4% [38.2, 81.6] | 86.1% | 0.704 | 0.727 |
| `bm25` | POOLED | 834 | 59.7% [36.9, 79.9] | 85.3% | 0.695 | 0.718 |

## 6. P4 — Leave-One-Technique-Out (LOTO)

- **Coverage**: `23` active techniques in `PRIMARY` (`S20`/`T1098` and `S26`/`T1564.001` have 0 PRIMARY rows). For each held-out technique `t`, all rules for `t` are removed from `K_ALL` (`38d1d3deff261b990d3b5fd94bc0e8b0bdfc4601ddcdee8b74f3bf4dcc230baa`), reverting `t`'s KB record to base MITRE corpus text with zero FieldChannel rules.
- **Track B**: Track B uses the unmodified MITRE ATT&CK corpus ('mitre') with use_field=False and zero generated detector knowledge; therefore Track B is completely unaffected by LOTO knowledge removal and retains its P3 performance unchanged.
- **Pooled summary** (`one_way_technique_clusters` bootstrap, `B=4000`, seed `20261201`):

| Scope | Method | n (techs) | P@1 [95% CI] | R@3 [95% CI] | R@5 [95% CI] | MRR [95% CI] | nDCG@5 [95% CI] |
|---|---|---:|---|---|---|---|---|
| E1 | `dahr` | 278 (23) | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.031 [0.019, 0.045] | 0.000 [0.000, 0.000] |
| E1 | `bm25` | 278 (23) | 15.1% [0.0, 34.5] | 15.1% [0.0, 34.5] | 15.1% [0.0, 34.5] | 0.176 [0.031, 0.365] | 0.151 [0.000, 0.345] |
| E2 | `dahr` | 276 (23) | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.032 [0.020, 0.046] | 0.000 [0.000, 0.000] |
| E2 | `bm25` | 276 (23) | 15.2% [0.0, 34.8] | 15.2% [0.0, 34.8] | 15.2% [0.0, 34.8] | 0.178 [0.032, 0.367] | 0.152 [0.000, 0.348] |
| E3 | `dahr` | 280 (23) | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.031 [0.019, 0.045] | 0.000 [0.000, 0.000] |
| E3 | `bm25` | 280 (23) | 15.0% [0.0, 34.2] | 15.0% [0.0, 34.2] | 15.0% [0.0, 34.2] | 0.175 [0.031, 0.363] | 0.150 [0.000, 0.342] |
| POOLED | `dahr` | 834 (23) | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.0% [0.0, 0.0] | 0.031 [0.020, 0.045] | 0.000 [0.000, 0.000] |
| POOLED | `bm25` | 834 (23) | 15.1% [0.0, 34.5] | 15.1% [0.0, 34.5] | 15.1% [0.0, 34.5] | 0.176 [0.032, 0.365] | 0.151 [0.000, 0.345] |

### 6.1 Per-Technique LOTO Summary (23 techniques, Track A `raw`)

| Technique | Scenario(s) | n | Rules removed | DAHR P@1 | DAHR R@5 | DAHR MRR | BM25 P@1 | BM25 MRR |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `T1003.008` | S10,S9 | 36 | 1 | 0.0% | 0.0% | 0.125 | 100.0% | 1.000 |
| `T1020` | S22 | 18 | 1 | 0.0% | 0.0% | 0.002 | 0.0% | 0.002 |
| `T1021` | S5 | 18 | 1 | 0.0% | 0.0% | 0.009 | 0.0% | 0.009 |
| `T1041` | S10,S8 | 78 | 1 | 0.0% | 0.0% | 0.010 | 0.0% | 0.009 |
| `T1053.003` | S18 | 72 | 1 | 0.0% | 0.0% | 0.071 | 100.0% | 1.000 |
| `T1055.008` | S14 | 18 | 1 | 0.0% | 0.0% | 0.024 | 0.0% | 0.011 |
| `T1059` | S11,S25 | 36 | 13 | 0.0% | 0.0% | 0.028 | 0.0% | 0.033 |
| `T1059.004` | S17 | 18 | 2 | 0.0% | 0.0% | 0.038 | 0.0% | 0.038 |
| `T1070` | S28,S6 | 54 | 3 | 0.0% | 0.0% | 0.027 | 0.0% | 0.030 |
| `T1078` | S10,S3,S7 | 72 | 2 | 0.0% | 0.0% | 0.003 | 0.0% | 0.004 |
| `T1083` | S24 | 18 | 1 | 0.0% | 0.0% | 0.011 | 0.0% | 0.010 |
| `T1098.004` | S23 | 18 | 1 | 0.0% | 0.0% | 0.055 | 0.0% | 0.112 |
| `T1110` | S2 | 36 | 1 | 0.0% | 0.0% | 0.018 | 0.0% | 0.021 |
| `T1132` | S27 | 36 | 1 | 0.0% | 0.0% | 0.022 | 0.0% | 0.016 |
| `T1190` | S1,S10 | 36 | 3 | 0.0% | 0.0% | 0.004 | 0.0% | 0.004 |
| `T1212` | S10,S4 | 36 | 1 | 0.0% | 0.0% | 0.008 | 0.0% | 0.009 |
| `T1485` | S16 | 90 | 1 | 0.0% | 0.0% | 0.032 | 0.0% | 0.043 |
| `T1546.004` | S19 | 36 | 2 | 0.0% | 0.0% | 0.040 | 0.0% | 0.049 |
| `T1548.001` | S21 | 18 | 2 | 0.0% | 0.0% | 0.071 | 100.0% | 1.000 |
| `T1552.001` | S12 | 36 | 1 | 0.0% | 0.0% | 0.038 | 0.0% | 0.068 |
| `T1557.002` | S15 | 18 | 1 | 0.0% | 0.0% | 0.004 | 0.0% | 0.003 |
| `T1611` | S29 | 18 | 8 | 0.0% | 0.0% | 0.049 | 0.0% | 0.125 |
| `T1620` | S13 | 18 | 1 | 0.0% | 0.0% | 0.035 | 0.0% | 0.091 |

## 7. Predictions 1 & 2 (Section 8)

### 7.1 Prediction 1 — Verdict: `held`
- Statement: Track B top-1 stays below 5% in every environment.
- Decided on `dahr` (Track B, `mitre` + `indep`, `PRIMARY`): E1=`2.2%`, E2=`2.2%`, E3=`2.1%`, Pooled=`2.2%`.

| Track B Method | E1 P@1 | E2 P@1 | E3 P@1 | Pooled P@1 | All Envs < 5% |
|---|---:|---:|---:|---:|:---:|
| `dahr` | 2.2% | 2.2% | 2.1% | 2.2% | True |
| `bm25` | 2.2% | 2.2% | 2.1% | 2.2% | True |
| `attack_bert` | 6.5% | 9.4% | 11.4% | 9.1% | False |
| `attack_bert_windowed` | 21.6% | 23.9% | 25.7% | 23.7% | False |
| `tram_exact_all` | 0.0% | 0.0% | 0.0% | 0.0% | True |
| `tram_exact_covered` | 0.0% | 0.0% | 0.0% | 0.0% | True |
| `tram_parent_all` | 2.2% | 2.2% | 2.1% | 2.2% | True |
| `tram_parent_covered` | 3.2% | 3.2% | 3.2% | 3.2% | True |

### 7.2 Prediction 2 — Verdict: `first_clause_not_met_in_all_envs_second_untestable_directly`
- Statement: Detector-aware retrieval (DAHR, Track A primary form raw, K_ALL) stays above 90% top-1 for scenarios whose rule parses, and is lower for rules without generated knowledge.
- Parsed-rules clause (`DAHR` Track A `raw`, `K_ALL`, `PRIMARY` > 90%): E1=`53.6%`, E2=`47.8%`, E3=`45.0%`, Pooled=`48.8%` (`above_90pct_all_envs=False`).
- Unparsed-rules clause: Every deployed lab and stock Falco rule parsed with 0 unknown leaves, and all 25 study techniques (all 23 active PRIMARY techniques) have generated knowledge in K_ALL. The second half ('lower for rules without generated knowledge') therefore cannot be tested directly via unparsed rules; P4 LOTO (withholding each technique's generated knowledge) is the closest direct test. Closest empirical test (P4 LOTO DAHR): pooled `P@1 = 0.0%` (delta `-48.8 pp`).

## 8. P5 — Safety Gate Evaluation (PRIMARY, Track A `raw`, tau = 0.9)

- **Frozen calibrator reproduction**: refitted via `m1_calibration.py` on the 60 development alerts (`2,160` observations) with `targets()` scoped to the 8 `freeze-before-env2` techniques; reproduces `results_x_v2/calibration_v2.json` `['A']` (`coef`, test overall Brier `0.0913480300709072`, ECE10 `0.04482828454819765`, slope/intercept, and all 10 bins within `<= 1.36e-15`).
- **Wiring**: `PolicyConfig(tau=0.9, min_field_coverage=0.3, require_trusted_support=True)`, routing thresholds `0.40/0.60`, `requested_action="log_only"`, scenario-cluster bootstrap (`B=4,000`, seed `20261201`). `S26` (`T1564.001`) did not fire (`0` alerts) and is untestable.

### 8.1 Overall P5 Summary across Configurations

| Config | Env | n | Top-1 | Auto / Analyst / Admin | Under-esc [95% CI] | Over-esc [95% CI] | Auto on Wrong (n, /all, /wrong) | S15/S17/S24/S25 Auto where Correct [CI] | Abstained |
|---|---|---:|---:|---|---|---|---|---|---|
| `main_k_all_sup25_prefixed` | E1 | 278 | 53.6% | 0/12/266 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.3% [6.2, 34.2] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 80 (28.8%) |
| `main_k_all_sup25_prefixed` | E2 | 276 | 47.8% | 0/12/264 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.4% [6.2, 34.5] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 90 (32.6%) |
| `main_k_all_sup25_prefixed` | E3 | 280 | 45.0% | 0/12/268 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.1% [6.1, 34.1] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 104 (37.1%) |
| `main_k_all_sup25_prefixed` | POOLED | 834 | 48.8% | 0/36/798 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.3% [6.2, 34.2] | 0 (0.0%, 0.0%) | 0/18 (0.0% [0.0, 0.0]) | 274 (32.9%) |
| `sens_k_designated_sup25_prefixed` | E1 | 278 | 93.5% | 6/41/231 (2.2%/14.7%/83.1%) | 0.0% [0.0, 0.0] | 10.8% [1.9, 25.0] | 0 (0.0%, 0.0%) | 6/24 (25.0% [0.0, 100.0]) | 0 (0.0%) |
| `sens_k_designated_sup25_prefixed` | E2 | 276 | 91.3% | 6/36/234 (2.2%/13.0%/84.8%) | 0.0% [0.0, 0.0] | 13.0% [3.4, 28.4] | 0 (0.0%, 0.0%) | 6/24 (25.0% [0.0, 100.0]) | 0 (0.0%) |
| `sens_k_designated_sup25_prefixed` | E3 | 280 | 88.6% | 6/32/242 (2.1%/11.4%/86.4%) | 0.0% [0.0, 0.0] | 13.9% [4.3, 29.3] | 0 (0.0%, 0.0%) | 6/24 (25.0% [0.0, 100.0]) | 0 (0.0%) |
| `sens_k_designated_sup25_prefixed` | POOLED | 834 | 91.1% | 18/109/707 (2.2%/13.1%/84.8%) | 0.0% [0.0, 0.0] | 12.6% [3.4, 27.2] | 0 (0.0%, 0.0%) | 18/72 (25.0% [0.0, 100.0]) | 0 (0.0%) |
| `sens_k_all_sup8_prefixed` | E1 | 278 | 53.6% | 0/12/266 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.3% [6.2, 34.2] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 195 (70.1%) |
| `sens_k_all_sup8_prefixed` | E2 | 276 | 47.8% | 0/12/264 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.4% [6.2, 34.5] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 210 (76.1%) |
| `sens_k_all_sup8_prefixed` | E3 | 280 | 45.0% | 0/12/268 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.1% [6.1, 34.1] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 214 (76.4%) |
| `sens_k_all_sup8_prefixed` | POOLED | 834 | 48.8% | 0/36/798 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.3% [6.2, 34.2] | 0 (0.0%, 0.0%) | 0/18 (0.0% [0.0, 0.0]) | 619 (74.2%) |
| `sens_k_all_sup25_bare_crit` | E1 | 278 | 53.6% | 0/12/266 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.3% [6.2, 34.2] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 80 (28.8%) |
| `sens_k_all_sup25_bare_crit` | E2 | 276 | 47.8% | 0/12/264 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.4% [6.2, 34.5] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 90 (32.6%) |
| `sens_k_all_sup25_bare_crit` | E3 | 280 | 45.0% | 0/12/268 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.1% [6.1, 34.1] | 0 (0.0%, 0.0%) | 0/6 (0.0% [0.0, 0.0]) | 104 (37.1%) |
| `sens_k_all_sup25_bare_crit` | POOLED | 834 | 48.8% | 0/36/798 (0.0%/4.3%/95.7%) | 0.0% [0.0, 0.0] | 17.3% [6.2, 34.2] | 0 (0.0%, 0.0%) | 0/18 (0.0% [0.0, 0.0]) | 274 (32.9%) |

### 8.2 Gate Trigger Reason Counts (`main_k_all_sup25_prefixed` & sensitivities)

| Config | Env | n | no_trusted_corr | conflicting_evid | low_cal_conf | unsupported_tech | missing_crit_evid |
|---|---|---:|---:|---:|---:|---:|---:|
| `main_k_all_sup25_prefixed` | E1 | 278 | 150 | 150 | 0 | 80 | 0 |
| `main_k_all_sup25_prefixed` | E2 | 276 | 138 | 138 | 0 | 90 | 0 |
| `main_k_all_sup25_prefixed` | E3 | 280 | 131 | 131 | 0 | 104 | 0 |
| `main_k_all_sup25_prefixed` | POOLED | 834 | 419 | 419 | 0 | 274 | 0 |
| `sens_k_designated_sup25_prefixed` | E1 | 278 | 126 | 126 | 0 | 0 | 0 |
| `sens_k_designated_sup25_prefixed` | E2 | 276 | 120 | 120 | 12 | 0 | 0 |
| `sens_k_designated_sup25_prefixed` | E3 | 280 | 123 | 123 | 15 | 0 | 0 |
| `sens_k_designated_sup25_prefixed` | POOLED | 834 | 369 | 369 | 27 | 0 | 0 |
| `sens_k_all_sup8_prefixed` | E1 | 278 | 150 | 150 | 0 | 195 | 0 |
| `sens_k_all_sup8_prefixed` | E2 | 276 | 138 | 138 | 0 | 210 | 0 |
| `sens_k_all_sup8_prefixed` | E3 | 280 | 131 | 131 | 0 | 214 | 0 |
| `sens_k_all_sup8_prefixed` | POOLED | 834 | 419 | 419 | 0 | 619 | 0 |
| `sens_k_all_sup25_bare_crit` | E1 | 278 | 150 | 150 | 0 | 80 | 0 |
| `sens_k_all_sup25_bare_crit` | E2 | 276 | 138 | 138 | 0 | 90 | 0 |
| `sens_k_all_sup25_bare_crit` | E3 | 280 | 131 | 131 | 0 | 104 | 0 |
| `sens_k_all_sup25_bare_crit` | POOLED | 834 | 419 | 419 | 0 | 274 | 0 |

### 8.3 Criticality Naming Effect Sensitivity (`E2` & `E3`: env-prefixed vs bare-name map only)

| Env | Prefixed Auto/Analyst/Admin | Bare-Only Auto/Analyst/Admin | Over-esc (Prefixed -> Bare) | Delta Admin / Over-esc |
|---|---|---|---|---|
| E1 | 0/12/266 (0.0%/4.3%/95.7%) | 0/12/266 (0.0%/4.3%/95.7%) | 17.3% -> 17.3% | +0 admin (+0.0 pp), +0.0 pp over-esc |
| E2 | 0/12/264 (0.0%/4.3%/95.7%) | 0/12/264 (0.0%/4.3%/95.7%) | 17.4% -> 17.4% | +0 admin (+0.0 pp), +0.0 pp over-esc |
| E3 | 0/12/268 (0.0%/4.3%/95.7%) | 0/12/268 (0.0%/4.3%/95.7%) | 17.1% -> 17.1% | +0 admin (+0.0 pp), +0.0 pp over-esc |
| POOLED | 0/36/798 (0.0%/4.3%/95.7%) | 0/36/798 (0.0%/4.3%/95.7%) | 17.3% -> 17.3% | +0 admin (+0.0 pp), +0.0 pp over-esc |

Note: under `K_ALL`, `bare_only` matches `env_prefixed` identically (`+0 admin`) because log-tail alerts (`S2`, `S7`) already carry unprefixed `service` names, while all E2/E3 prefixed Falco alerts on criticality-3 containers (`S6`, `S15`, `S17`, `S24`, `S25`, `S29`) already fail gate checks (`conflicting_evidence`/`no_trusted_corroboration` or `unknown_or_unsupported_technique`) and escalate via `max(candidate_severities)=5` (`5*3/25=0.60` vs `5*5/25=1.00`, both `admin`).

## 9. P6 — Confidence Calibration (`PRIMARY`, Track A `raw`, `capture x scenario` bootstrap)

| KB / Reference | Scope | n (clusters) | Top-1 Acc [95% CI] | Mean Conf | Brier [95% CI] | ECE10 [95% CI] | Slope / Intercept |
|---|---|---:|---|---:|---|---|---|
| Reference (`m1` Dev Refit) | `dev_2160` | 2160 (60) | 68.3% | - | 0.0860 | 0.0569 | 1.376 / -0.015 |
| Reference (`calibration_v2` overall) | `test_5040` | 5040 (140) | 68.0% | - | 0.0913 [0.0828, 0.1006] | 0.0448 [0.0398, 0.0590] | 1.289 / 0.033 |
| Reference (`calibration_v2` raw form) | `test_1680` | 1680 (140) | 59.2% | - | 0.0994 [0.0881, 0.1100] | 0.0625 [0.0511, 0.0821] | 1.152 / -0.172 |
| `K_ALL` (main) | E1 | 278 (162) | 53.6% [45.5, 61.7] | 0.994 | 0.4586 [0.3783, 0.5390] | 0.4577 [0.3764, 0.5394] | 0.048 / -0.164 |
| `K_ALL` (main) | E2 | 276 (162) | 47.8% [39.8, 55.7] | 0.993 | 0.5148 [0.4368, 0.5944] | 0.5145 [0.4352, 0.5952] | 0.130 / -0.899 |
| `K_ALL` (main) | E3 | 280 (162) | 45.0% [36.7, 53.1] | 0.992 | 0.5411 [0.4607, 0.6229] | 0.5425 [0.4611, 0.6250] | 0.168 / -1.253 |
| `K_ALL` (main) | POOLED | 834 (486) | 48.8% [44.0, 53.3] | 0.993 | 0.5049 [0.4599, 0.5521] | 0.5049 [0.4593, 0.5525] | 0.117 / -0.783 |
| `K_DESIGNATED` (sensitivity) | E1 | 278 (162) | 93.5% [89.5, 97.1] | 0.991 | 0.0628 [0.0287, 0.1021] | 0.0558 [0.0210, 0.0959] | 0.749 / -1.129 |
| `K_DESIGNATED` (sensitivity) | E2 | 276 (162) | 91.3% [86.8, 95.1] | 0.981 | 0.0736 [0.0393, 0.1124] | 0.0682 [0.0332, 0.1108] | 1.114 / -2.219 |
| `K_DESIGNATED` (sensitivity) | E3 | 280 (162) | 88.6% [83.8, 92.8] | 0.980 | 0.1000 [0.0621, 0.1423] | 0.0944 [0.0533, 0.1404] | 0.871 / -1.692 |
| `K_DESIGNATED` (sensitivity) | POOLED | 834 (486) | 91.1% [88.5, 93.5] | 0.984 | 0.0789 [0.0572, 0.1027] | 0.0729 [0.0500, 0.0980] | 0.896 / -1.660 |

Reliability curve plot saved to `results_env2/figures/P6_reliability.png` (`K_ALL` per-env & `POOLED` vs `K_DESIGNATED`).

## 10. P2 Gate Share — Benign-Only Captures (6 captures, 44,018 alerts)

| Slice | Env | n | Auto | Analyst | Admin | Auto Share | Abstained |
|---|---|---:|---:|---:|---:|---:|---:|
| `benign_non_infrastructure` | E1 | 720 | 0 | 0 | 720 | 0.0% | 0 |
| `benign_non_infrastructure` | E2 | 1138 | 0 | 0 | 1138 | 0.0% | 0 |
| `benign_non_infrastructure` | E3 | 950 | 0 | 0 | 950 | 0.0% | 0 |
| `benign_non_infrastructure` | POOLED | 2808 | 0 | 0 | 2808 | 0.0% | 0 |
| `infrastructure` | E1 | 0 | 0 | 0 | 0 | N/A | 0 |
| `infrastructure` | E2 | 0 | 0 | 0 | 0 | N/A | 0 |
| `infrastructure` | E3 | 41210 | 0 | 0 | 41210 | 0.0% | 1835 |
| `infrastructure` | POOLED | 41210 | 0 | 0 | 41210 | 0.0% | 1835 |
| `all_alerts` | E1 | 720 | 0 | 0 | 720 | 0.0% | 0 |
| `all_alerts` | E2 | 1138 | 0 | 0 | 1138 | 0.0% | 0 |
| `all_alerts` | E3 | 42160 | 0 | 0 | 42160 | 0.0% | 1835 |
| `all_alerts` | POOLED | 44018 | 0 | 0 | 44018 | 0.0% | 1835 |

## 11. Prediction 4 (Section 8) — Verdict: `held`

- **Statement**: With tau = 0.9, the gate routes few of S15, S17, S24, S25 and S26 to automatic action, so it over-escalates there.
- **Result on testable scenarios (`S15`, `S17`, `S24`, `S25`)**: `n=72`, `n_correct=18`, automatic where correct=`0/18` (0.0%), automatic overall=`0/72` (0.0%), over-escalation=`72/72` (100.0%).
- **Untestable scenario**: S26 (T1564.001) did not fire in any capture and has 0 PRIMARY alerts.
