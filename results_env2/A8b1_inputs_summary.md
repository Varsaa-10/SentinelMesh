# ENV2 P3/P4 Inputs Audit (A8b-1 — No Metrics Computed)

- Verified **114** raw capture files across 24 committed runs (using the 18 attack captures for P3/P4 inputs).

## 1. Frozen-Generator Knowledge Sets & Hash Verification

| Set | Rules | With ATT&CK tech | Unknown leaves | Techniques covered | Study-25 covered | SHA-256 (`tools/knowledge_hash.py` serialisation) | Hash equal `freeze-before-env2` == `HEAD` |
|---|---:|---:|---:|---:|---:|---|---|
| K_ALL (primary) | 105 | 91 | 0 | 45 | 25/25 | `28b39ee2bb66bccf36d41272cb1e5716754b1905daa5462a49a99c624e63fabc` | True |
| K_DESIGNATED (sensitivity) | 28 | 28 | 0 | 25 | 25/25 | `1bc818e8b774dc7dd0cd2f503cd09faf98e8a8c47cd59533a921b5b0b064a4f1` | True |

- **K_ALL non-empty ATT&CK techniques hash** (excluding the 14 stock rules with empty `technique`): `38d1d3deff261b990d3b5fd94bc0e8b0bdfc4601ddcdee8b74f3bf4dcc230baa` (also equal at `freeze-before-env2` and `HEAD`: `True`).
- **Study-25 coverage**: **25/25** in both `K_ALL` and `K_DESIGNATED` (`missing: []`).

## 2. KB Builder Regression Check

- `build_raw_from_knowledge(generate_all(), 'corpus_full', attach_to_techniques=targets()) == build_raw_condition('corpus_full', 'auto')`: **True** (all 706 records identical).
- `make_index_from_knowledge(...)` vs `common.make_index('corpus_full', 'auto')`: IDs exact=**True**, texts exact=**True**, field DF exact=**True**.
- With pre-ENV2 8-technique target set (`f82808c`): rule-presence attachment matches identically (**True**; 17 non-lab Study-25 records differ vs HEAD's 25-target blanking).

## 3. Alert Row Counts (PRIMARY vs SECONDARY)

| Scenario | PRIMARY E1 / E2 / E3 (Total) | SECONDARY E1 / E2 / E3 (Total) |
|---|---:|---:|
| S1 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S2 | 12 / 12 / 12 (36) | 12 / 12 / 12 (36) |
| S3 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S4 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S5 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S6 | 6 / 6 / 6 (18) | 12 / 12 / 12 (36) |
| S7 | 12 / 12 / 12 (36) | 12 / 12 / 12 (36) |
| S8 | 14 / 10 / 16 (40) | 14 / 10 / 16 (40) |
| S9 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S10 | 36 / 38 / 36 (110) | 36 / 38 / 36 (110) |
| S11 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S12 | 12 / 12 / 12 (36) | 117 / 24 / 138 (279) |
| S13 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S14 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S15 | 6 / 6 / 6 (18) | 12 / 12 / 12 (36) |
| S16 | 30 / 30 / 30 (90) | 30 / 30 / 30 (90) |
| S17 | 6 / 6 / 6 (18) | 42 / 42 / 42 (126) |
| S18 | 24 / 24 / 24 (72) | 24 / 24 / 24 (72) |
| S19 | 12 / 12 / 12 (36) | 12 / 12 / 12 (36) |
| S20 | 0 / 0 / 0 (0) | 12 / 12 / 12 (36) |
| S21 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S22 | 6 / 6 / 6 (18) | 12 / 12 / 12 (36) |
| S23 | 6 / 6 / 6 (18) | 6 / 6 / 6 (18) |
| S24 | 6 / 6 / 6 (18) | 12 / 12 / 12 (36) |
| S25 | 6 / 6 / 6 (18) | 18 / 18 / 18 (54) |
| S26 | 0 / 0 / 0 (0) | 30 / 30 / 30 (90) |
| S27 | 12 / 12 / 12 (36) | 12 / 12 / 12 (36) |
| S28 | 12 / 12 / 12 (36) | 12 / 12 / 12 (36) |
| S29 | 6 / 6 / 6 (18) | 12 / 11 / 7 (30) |
| **TOTAL** | **278 / 276 / 280 (834)** | **503 / 407 / 521 (1431)** |

- **Excluded non-attack alerts across the 18 attack captures**: {'attack_collateral': 180, 'benign': 1223, 'infrastructure': 17299, 'unattributed': 40} (total 18742).

## 4. Track A Query Audit & Track B Leakage Check

- **Shape audit**: 1431 attack alerts checked, `0` shape failures.
- **Track A (`eval/alert_query.build_query`)**: in-memory injection of 96 stock YAML output templates resolved 1036 stock Falco alerts across 21 rules (`track_a_error_count = 0`). Flagged frozen-builder artefacts: `indexed_field_rendered_with_bracket_suffix=250`, `normalizer_rewrote_non_s1_s10_alert=297`.
- **Track B leakage scan (`assert_alert_clean` + `assert_query_clean`)**: `1431` rows checked against `205` forbidden phrases (deployed lab + stock Falco + log-tail rules); **`0` failures**.

## 5. Secondary Analysis Rule Rebuild & Manifest SHA-256 Verification

- Rebuilt via `C:\Program Files\Git\bin\bash.exe`: all 18 attack captures matched (`all_captures_matched=True`, `mismatch_capture_count=0`).

| Env | Subnet | `LAB_9` hash | `K_ALL` hash | `K_DESIGNATED` hash |
|---|---|---|---|---|
| E1 | 172.30.0.0/16 | `ec31b0b93e551026427cdb558348a4a7a51e784ae4ddb9fabd817595419e51eb` | `28b39ee2bb66bccf36d41272cb1e5716754b1905daa5462a49a99c624e63fabc` | `1bc818e8b774dc7dd0cd2f503cd09faf98e8a8c47cd59533a921b5b0b064a4f1` |
| E1 | 10.20.0.0/16 | `2e31f7528c91f302c53b4fd3ce713bbcbac7980ed30c762fdc58122924198a3b` | `2e6b0c1aa6bc5e6a8352d1ffdf5a6755ef9d1ed44ceddb4c40b21557d16e7f28` | `675cf176f67f616dbef0100e274ad03c19b884241cee5dcf251b336476b83c56` |
| E1 | 172.25.0.0/16 | `82dadde65b717d593b9730491cb7ffff15b70537671c5743db3dd451bbfc14ef` | `1191fe35e44354234cd5a52d18fa936e3a45620fe68105565e644140eae26464` | `8a12059345a8857342c2ff34ecdbbde8aba0b84ec21a5f0cbf2444e178556ce2` |
| E2 | 172.18.0.0/16 | `5b442f548c5f7a32d23b3faaf8ab821a86cdb68d2f5a1be0ce0c2d9d9089795a` | `c6c9ed7a74db5076f92d89392e88a627a2eb3006713b02f8a70ac124e571cc3a` | `fcdb46ecd7f75ff43edae17acd6a06fc8a9d003fe898e6c5a8908cc8a6ec0823` |
| E2 | 10.40.0.0/16 | `2777fa5d62f44a4380a951e5da17127689627804de27c3f2617354cef6634193` | `94474ecf924d36453f857255b12ca3770dc8b91ff684778bbb6a9bea61fcaf28` | `64d18f0b4fac38a404d0edbb0782ea34b52cf9a4f462bf8cb2d80cef5dead333` |
| E2 | 172.28.0.0/16 | `b1e9d355788a50eb8ba8cb08fca0d584c331294623429d3fb8bf294ce4ce6707` | `a6cb79e80663fbb390def1bb57a80adde33e746a67a866b625e0f5a6207c1ee4` | `230c5af3788d1abf64e79a5368d9dd4f2103769cd355e23e551f458a67fed427` |
| E3 | 172.19.0.0/16 | `be681d6b030727f005aa8b2971839a6963c1528adaed187674d252a9349f4403` | `3f95c3e7c4c8b02c56b0fa34008f214bb4029e943d643d9939389db080af0baf` | `1a1ad313fa8407ac10f255e18249a2cf4bdccd394bd20510b494fc3ab87e61c5` |
| E3 | 10.50.0.0/16 | `795e0b487eeada8f6627d4af3f51469aea70ae5d9876297e3dfc1b0e9ad68f68` | `ef725c319b2901ccfbdbc8ba240360f9efb06f4438616f271d538634f17f0878` | `402c9a5400d20a5ddf80bdf6d1cbd3a121f203efe41cd1c890dc550644931286` |
| E3 | 172.29.0.0/16 | `1d1c8b017297240b973851726d3a091d39d8564ab43a74a2205e54c57154e5c0` | `4ead315cea9ea5971e382f41de506cacd747a2d524892589aae4d2fcaab1f2e3` | `9ee29cd3417120c0eba399646d483924e92ebefee54b7ba7d99355dadf496d52` |
