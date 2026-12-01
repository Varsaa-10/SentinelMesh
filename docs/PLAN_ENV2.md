# SentinelMesh: plan for the second data collection (environments, techniques, benign traffic)

Status: frozen. Prerequisite (section 1) done in commit 76efd0d: all 19 stock rules parse, the 9 lab detectors' generated knowledge is byte-identical, and pytest passes on Linux (149 passed, 3 skipped).
Code state at drafting: commit `f82808c` (main).

## 0. Rules for this round

1. **Freeze first.** After the tag `freeze-before-env2`, no change to:
   - detector rules
   - generated knowledge or the knowledge generator
   - DAHR weights
   - the calibrator or the abstention threshold
   - gate rules or routing thresholds
   - query builders or ground-truth entries
2. **Log any unavoidable change.** Record it in section 9 with the date, the reason and the captures it affects. Report results with and without it.
3. **Use the existing development data only.** Development data is the existing development captures and nothing else. All new captures are test data.
4. **Keep the labs isolated.** Every lab runs on a host-only or internal network in a VM that can be thrown away. No port forwarding and no tunnel.

## 1. Prerequisite (before the freeze): read Falco's stock rules

On 15 Nov 2026, `falco_cond.parse_condition` could not parse any of the 19 stock rules in section 3. With macros expanded by hand, 7 of 19 parsed. The parser has to be extended to handle:
- macro references, including bare boolean macros such as `spawned_process` and `container`
- indexed fields such as `proc.aname[2]`
- unquoted list items containing brackets or colons, such as `runc:[0:PARENT]`
- the operators the stock rules use that it does not yet support

**Acceptance:**
- all 19 rules in section 3 parse
- the existing 9 lab detectors give byte-identical generated knowledge
- `python3 -m pytest -q` passes on Linux

Commit this before the freeze.

Rules that still cannot be parsed after this work stay in the study as detectors. They get no generated knowledge, and the paper reports them as not covered.

## 2. Environments

| Id | Host | Container runtime | Configuration differences | Captures |
|---|---|---|---|---|
| E1 | Existing lab setup (Kali VM, kernel 6.12.13, Docker, Falco 0.45.0) | Docker | none (reference) | 6 attack + 2 benign-only |
| E2 | Ubuntu 24.04 VM | Docker (latest stable) | `env/E2.env`: prefix `smx` (`smx-webapp`, `smx-authservice`, `smx-database`, `smx-logcollector`, `smx-dashboard`; network `smx_net`), host ports `6000/6001/6432/3300/25224`, log dir `/srv/smx/logs`, DB name `smx`, rotated non-attacked credentials (`DB_PASS`, `JWT_SECRET`, `TEST_PASS`), kept scenario-required credentials (`admin/admin123` for S3/S10, Grafana `admin/admin` for S7) | 6 attack + 2 benign-only |
| E3 | Fedora 43 Workstation VM (kernel 6.17.1-300.fc43, locked via `excludepkgs=kernel*`) | Podman (rootful, Docker-compatible API at `/run/podman/podman.sock`; `docker` CLI + `docker compose` v2 clients; `podman-compose` not used; fallback: k3s with containerd, Falco as DaemonSet) | `env/E3.env`: `CONTAINER_ENGINE=podman` (`DOCKER_HOST=unix:///run/podman/podman.sock`), prefix `sme3` (`sme3-webapp`, `sme3-authservice`, `sme3-database`, `sme3-logcollector`, `sme3-dashboard`; network `sme3_net`), host ports `7000/7001/7432/3400/26224`, log dir `/srv/sme3/logs`, DB name `sme3`, SELinux `:ro,Z` bind mounts, rotated non-attacked credentials (`DB_PASS`, `JWT_SECRET`, `TEST_PASS`), kept scenario-required credentials (`admin/admin123` for S3/S10, Grafana `admin/admin` for S7); rootful instead of rootless (see section 9) | 6 attack + 2 benign-only |

- Attack captures use three subnets per environment, two captures each (`linux_run/set_subnet.sh`).
- Each benign-only capture runs at least 1 hour.
- Record kernel, runtime and Falco versions in every `run_manifest.txt`, and keep SHA-256 checksums for every capture.

## 3. Attack scenarios

**Detectors:** Falco default rules from `falcosecurity/rules` at commit `e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428` (files `falco_rules.yaml`, `falco-incubating_rules.yaml`, `falco-sandbox_rules.yaml`). Load all three files.

**Ground truth:** the ATT&CK technique is the tag the Falco maintainers attached to the rule. The team does not assign it. Where that tag differs from what ATT&CK's own definitions suggest, the case is listed in section 4 and given to the annotators.

**Severity (1–5):** set below, before any run.

**Asset criticality:** taken from the existing ground truth:
- webapp 4
- authservice 5
- database 5
- logcollector 3
- dashboard 3

S1–S10 are unchanged and run in every environment.

| Id | Attack action (inside the target container) | Falco rule (file) | Technique (Falco tag) | Target | Sev | Crit | Expected route |
|---|---|---|---|---|---|---|---|
| S11 | Interactive shell via `docker exec -it ... sh` | Terminal shell in container (stable) | T1059 | webapp | 3 | 4 | analyst |
| S12 | `grep -r "BEGIN RSA PRIVATE" /` and `find / -name id_rsa` | Search Private Keys or Passwords (stable) | T1552.001 | webapp | 4 | 4 | admin |
| S13 | Run a binary from a memfd (Python `os.memfd_create` + exec) | Fileless execution via memfd_create (stable) | T1620 | webapp | 4 | 4 | admin |
| S14 | `gdb -p` / `strace -p` attach to the service process | PTRACE attached to process (stable) | T1055.008 | authservice | 5 | 5 | admin |
| S15 | Open a raw packet socket (`tcpdump -i eth0 -c 5`) | Packet socket created in container (stable) | T1557.002 | logcollector | 3 | 3 | auto |
| S16 | `shred`/`rm -rf` on a copy of the data directory | Remove Bulk Data from Disk (stable) | T1485 | database | 5 | 5 | admin |
| S17 | Copy a script to `/dev/shm` and execute it | Execution from /dev/shm (stable) | T1059.004 | dashboard | 3 | 3 | auto |
| S18 | Add a crontab entry | Schedule Cron Jobs (incubating) | T1053.003 | webapp | 4 | 4 | admin |
| S19 | Append a line to `~/.bashrc` | Modify Shell Configuration File (incubating) | T1546.004 | authservice | 4 | 5 | admin |
| S20 | `useradd` a new account | User mgmt binaries (incubating) | T1098 | database | 4 | 5 | admin |
| S21 | `chmod u+s` on a copied binary | Set Setuid or Setgid bit (incubating) | T1548.001 | webapp | 4 | 4 | admin |
| S22 | `scp` a file to another lab container | Launch Remote File Copy Tools in Container (incubating) | T1020 | database | 5 | 5 | admin |
| S23 | Append a key to `~/.ssh/authorized_keys` | Adding ssh keys to authorized_keys (incubating) | T1098.004 | webapp | 4 | 4 | admin |
| S24 | `cat /proc/1/environ` | Read environment variable from /proc files (incubating) | T1083 | logcollector | 2 | 3 | auto |
| S25 | `nmap` scan of the lab subnet | Launch Suspicious Network Tool in Container (incubating) | T1059 | dashboard | 2 | 3 | auto |
| S26 | Create a hidden directory and file | Create Hidden Files or Directories (sandbox) | T1564.001 | logcollector | 3 | 3 | auto |
| S27 | `echo ... \| base64 -d \| sh` | Decoding Payload in Container (sandbox) | T1132 | webapp | 4 | 4 | admin |
| S28 | `rm ~/.bash_history` | Delete or rename shell history (incubating) | T1070 | authservice | 3 | 5 | admin |
| S29 | `mount` inside a privileged debug container (disposable VM only) | Mount Launched in Privileged Container (incubating) | T1611 | debug (privileged) | 5 | 3 | admin |

- **Expected route** is the impact tier at full confidence, using risk = severity × criticality / 25: automatic below 0.40, analyst below 0.60, administrator otherwise.
- **S15, S17, S24, S25 and S26** are the scenarios where automatic action is the correct route. They test the gate's known gap.
- **S28 tests detector independence:** it is a second, independently written detector for a technique the lab already covers (T1070).
- **Counts:** the study goes from 8 to 25 techniques, and from 5 to 11 tactics.
- **Before the freeze:** for every scenario, write in `ground_truth.json` whether you expect an alert (yes/no) and why. These predictions are scored after the run.

## 4. Known ambiguous labels (given to annotators, reported in the paper)

- **S15:** a raw packet socket is tagged ARP cache poisoning (T1557.002); capturing packets fits Network Sniffing (T1040).
- **S24:** reading `/proc/*/environ` is tagged File and Directory Discovery (T1083); credential access (T1552) also fits.
- **S25:** running `nmap` is tagged Command and Scripting Interpreter (T1059); Network Service Discovery (T1046) fits better.
- **S27:** decoding a payload is tagged Data Encoding (T1132); Deobfuscate/Decode Files (T1140) also fits.
- **S20:** `useradd` is tagged Account Manipulation (T1098); Create Account (T1136.001) also fits.
- **Existing cases:** listed in Supplementary Table S6 of the manuscript.

## 5. Benign workload

`benign_workload.sh` runs during every attack capture. In benign-only captures it runs alone.

**Activities:**
- correct logins
- single mistyped passwords, at most one per account per minute
- normal Grafana dashboard views
- a `pg_dump` backup from an authorised container
- log rotation
- an administrator reading configuration files
- package index updates
- `docker exec` for routine checks
- outbound HTTPS to common sites

**Scoring:**
- Every alert in a benign-only capture is a false positive.
- Alerts during attack captures that match no scenario script are counted separately.

## 6. Independent labelling

Follow `annotation/PROTOCOL.md`:
- 2–3 annotators who took no part in the project
- a new blinded packet that includes alerts from E2, E3 and the benign captures
- agreement computed by `sentinelmesh_x/annotation.py`

For item 3, the same annotators write the field rules they would expect for 4 detectors: S2, S9, S12 and S18.

## 7. Analyses (fixed now)

| Id | Outcome | Unit and clustering |
|---|---|---|
| P1 | Detection rate per scenario and environment, and agreement with the predicted yes/no | captures |
| P2 | False alarms per hour of benign activity, per rule and environment, and the share the gate routes to automatic action; report false alarms for container processes and host processes separately (the totals stay as defined) | captures |
| P3 | Track A and Track B P@1, R@5, MRR, nDCG@5 per environment, and leave-one-environment-out | two-way cluster bootstrap over environment and scenario |
| P4 | Leave-one-technique-out over all 25 techniques | technique clusters |
| P5 | Gate: under-escalation, over-escalation, automatic action on a wrong prediction, and automatic action where correct (S15, S17, S24, S25, S26), with τ = 0.9 and thresholds 0.40/0.60 fixed | scenario clusters |
| P6 | Calibration (Brier, 10-bin ECE) of the frozen calibrator on new data | original-alert clusters |
| P7 | Annotator agreement (Cohen's and Fleiss' kappa), and agreement with Falco tags and with system output | alerts |

P3 for E2/E3 uses the frozen E1 knowledge (primary); a secondary analysis regenerates knowledge from each environment's deployed rule files with the frozen generator.

Statistical conventions for all analyses:
- tests are two-sided at α = 0.05
- Holm correction within each outcome family
- exact p-values and 95% intervals
- seeds fixed in the scripts

## 8. Predictions (recorded before any run)

1. Track B top-1 stays below 5% in every environment.
2. Detector-aware retrieval stays above 90% top-1 for scenarios whose rule parses, and is lower for rules without generated knowledge.
3. The shell, package-management and network-tool rules raise false alarms during the benign workload.
4. With τ = 0.9, the gate routes few of S15, S17, S24, S25 and S26 to automatic action, so it over-escalates there.
5. Detection is the same across subnets within an environment, and may differ between E1, E2 and E3 for the Podman and k3s setups.

## 9. Change log after the freeze

| Date | Change | Reason | Captures affected |
|---|---|---|---|
| 2026-11-15 | Added `S11`–`S29` entries to `eval/ground_truth.json` (`falco-stock` source, rule metadata, pre-run `expected_alert` predictions and reasons; `S1`–`S10` unchanged) | implements plan section 3/5; no capture taken yet | all new ENV2 captures (none taken yet) |
| 2026-11-15 | Added `attack_scripts/scenario11_*.sh`–`scenario29_*.sh`, updated service Dockerfiles (`cron`, `postgresql-client` on `webapp`; `gdb`, `strace` on `authservice`; `tcpdump` on `logcollector`; `coreutils`, `openssh-client`, `shadow` on `database`; `nmap` on `dashboard`), updated `docker-compose.yml`, and added `docker-compose.debug.yml` for `--privileged-debug` `S29` | implements plan section 3/5; no capture taken yet | all new ENV2 captures (none taken yet) |
| 2026-11-15 | Added `linux_run/benign_workload.sh --duration MINUTES` covering all section 5 benign activities | implements plan section 3/5; no capture taken yet | all new ENV2 captures and benign-only captures (none taken yet) |
| 2026-11-15 | Updated `eval/harness.py` (`--include-stock-falco`, `S11`–`S28` + gated `S29 --privileged-debug`, per-scenario UTC windows, `--benign-minutes N`, `--benign-only`) and `detection/falco-rules/falco_shim.py` (empty `scenario` plus `falco_tags` on non-`sN` rules; lab rules unchanged) | implements plan section 3/5; no capture taken yet | all new ENV2 captures (none taken yet) |
| 2026-11-15 | Analysis clarification (`eval/attribute.py`): an alert belongs to scenario `X` iff its timestamp falls in `X`'s recorded window and its container matches `X`'s target (otherwise `"unattributed"`); attributed alerts take `X`'s ground-truth technique from `eval/ground_truth.json` while keeping Falco tags separately for comparison; every alert in a benign-only capture is a false positive | implements plan section 3/5; no capture taken yet | all new ENV2 analysis runs (none taken yet) |
| 2026-11-15 | Added benign action log (`$OUT/benign_actions.jsonl` written by `linux_run/benign_workload.sh` with `OUT` passed from `eval/harness.py`) recording `start`, `end`, `container` (or `host`), and `action` per benign action | analysis clarification / reproducibility; no capture taken yet | all new ENV2 and benign captures (none taken yet) |
| 2026-11-15 | Updated `eval/attribute.py` and `eval/harness.py` for benign overlap attribution (`attribution="ambiguous"` within ±2 s of a matching benign action inside a scenario window keeping both candidate labels; `attribution="benign"` false positive outside scenario windows) and dual reporting (ambiguous excluded vs counted as attack) | analysis clarification / reproducibility; no capture taken yet | all new ENV2 analysis runs (none taken yet) |
| 2026-11-15 | Pinned base image digests across `services/{webapp,authservice,logcollector,database,dashboard}/Dockerfile` (`python:3.11-slim@sha256:07d4824...`, `fluentd:v1.16-1@sha256:1ad8ae3...`, `postgres:15-alpine@sha256:23799e5...`, `grafana/grafana:13.3.1@sha256:0615ec4...`) and `docker-compose.debug.yml` (`alpine:3.19@sha256:6baf435...`); updated `eval/harness.py` to write running container image digests to `run_manifest.txt`, and fixed `docker-compose.yml` header comment (`127.0.0.1`) | analysis clarification / reproducibility; no capture taken yet | all new ENV2 builds and captures (none taken yet) |
| 2026-11-15 | Updated `linux_run/benign_workload.sh` (`benign_actions.jsonl`) so HTTP actions log under the reached service (`correct_login` -> `sentinelmesh-webapp` and `sentinelmesh-authservice`, `single_typo` -> `sentinelmesh-webapp`, `grafana_view` -> `sentinelmesh-dashboard`, `outbound_https` -> `host`), with regression test for `service: webapp` log-tail `ambiguous` overlap in `eval/test_attribute.py` | bug fix / attribution accuracy; no capture taken yet | all new ENV2 and benign captures (none taken yet) |
| 2026-11-15 | Updated `linux_run/benign_workload.sh` so benign `grafana_view` authenticates as `benign_viewer` (created once before logged actions via Grafana Admin API with a strong random password unless already present) rather than default `admin:admin` used by S7 | bug fix / avoid triggering S7 default-creds during benign workload; no capture taken yet | all new ENV2 and benign captures (none taken yet) |
| 2026-11-15 | Updated `linux_run/run_linux_baseline.sh` to append (`>>`) to `$RUN/run_manifest.txt`, hash `detection/falco-stock/*.yaml`, `linux_run/benign_workload.sh`, and `eval/attribute.py`, support `RUN_DIR` (default `eval/runs`), and forward remaining CLI args after optional `--reset` to `eval/harness.py` | infrastructure / wrapper reproducibility; no capture taken yet | all new ENV2 smoke and test runs (none taken yet) |
| 2026-11-15 | Updated `linux_run/benign_workload.sh` (`setup_grafana_viewer`) to log each Admin API call as action `grafana_setup` on `sentinelmesh-dashboard`, and updated `eval/attribute.py` (plus `eval/harness.py` scoring) so alerts matching `grafana_setup` (same container, ±2 s) get `attribution="setup"` and count as neither attack nor false positive | analysis clarification / setup exclusion; no capture taken yet | all new ENV2 and benign captures (none taken yet) |
| 2026-11-15 | Removed duplicate `profiles` key from the `ngrok` service in `docker-compose.yml` (added twice by commit f82808c) | Docker Compose refused to parse the file; ngrok stays opt-in, so lab behaviour is unchanged | none (no capture taken yet) |
| 2026-11-16 | F1 (benign pause): added `SM_ATTACK_LOCK` / busy-file coordination between `eval/harness.py` (`run_attack_scripts`) and `linux_run/benign_workload.sh`, recorded `lock_start`/`lock_end` in `scenario_windows.json`, logged `pause`/`resume` in `benign_actions.jsonl`, waited 2 s after `end` before unlocking, and raised `SECONDS_BETWEEN_ATTACKS` from 4 to 15 | prevent benign workload actions from overlapping attack scenario windows while letting benign actions run between scenarios | none (smoke runs only, not analysed) |
| 2026-11-16 | F2 (collateral attribution): updated `eval/attribute.py` so window alerts from another lab container, a non-lab non-host container (e.g. S5 `psql` helper), or `host` with `attack_scripts/` in `proc.cmdline`/`proc.pcmdline` get `attribution="attack_collateral"`, other host window alerts stay `"unattributed"`, and `"ambiguous"` remains as fallback on benign overlap | separate attack-induced collateral and host attack-script alerts from target hits and unrelated host system events | none (smoke runs only, not analysed) |
| 2026-11-16 | F3 (rule-level labels & scoring): kept `ground_truth_technique` and added `rule_technique` and `designated_rule` in `eval/attribute.py`; updated `eval/harness.py` (`score_against_ground_truth`) so `fired` counts `designated_rule` non-collateral alerts only, added per-attribution counts to summaries, and added a collateral alerts block to `linux_run/check_run.py` (`run_report.txt`) | distinguish the firing rule's technique from scenario truth and avoid counting collateral or non-designated rule triggers as scenario passes | none (smoke runs only, not analysed) |
| 2026-11-16 | F4 (S24 action fix): updated `attack_scripts/scenario24_read_proc_environ.sh` to run `docker exec` as PID 1's `Config.User` from `docker inspect -f '{{.Config.User}}' sentinelmesh-logcollector` (omitting `-u` if empty) instead of `-u 0` | root inside the container lacks `CAP_SYS_PTRACE`, so reading another user's `/proc/1/environ` was refused | none (smoke runs only, not analysed) |
| 2026-11-16 | F5 (S7 step 2 fix): updated `attack_scripts/scenario7_grafana_default_creds.sh` step 2 to request `/api/search?type=dash-db` instead of `/api/dashboards/home` (`scenario7_detector.py` unchanged) | `/api/dashboards/home` returned 404 on pinned Grafana 13.3.1; `/api/search?type=dash-db` preserves the same anonymous dashboard listing check | none (smoke runs only, not analysed) |
| 2026-11-16 | F6 (health polling): replaced fixed `sleep 30` in `linux_run/run_linux_baseline.sh` (`--reset`) with 2 s polling (up to 180 s) of `webapp /health`, `authservice /health`, and `Grafana /api/health`, failing clearly if any remains down | ensure services are ready before preflight/harness without relying on a fixed sleep | none (smoke runs only, not analysed) |
| 2026-11-16 | F7 (report): updated `linux_run/check_run.py` to skip the S10 chain check in `benign_only` captures | benign-only captures have no S10 attack chain and were falsely flagged as missing S10 stages | none (smoke runs only, not analysed) |
| 2026-11-16 | Smoke runs 20261116T042649Z and 20261116T044115Z (E1) kept locally, not committed, not used in any analysis. | initial smoke runs prior to F1–F7 fixes | none (smoke runs only, not analysed) |
| 2026-11-16 | F8 (quiet margin): updated `eval/harness.py` (`run_attack_scripts`) to wait 3 s after taking `SM_ATTACK_LOCK` and clearing the benign busy file before recording window `start` and firing the attack script, and to hold the lock 3 s (up from 2 s) after `end` | benign tolerance is ±2 s and timestamps round to whole seconds (`20261116T060830Z` had 16 alerts marked ambiguous by benign actions ending 1 s before window start) | none (smoke runs only, not analysed) |
| 2026-11-16 | F9 (designated rule): updated `eval/attribute.py` (`is_designated_rule`) so a lab-detector alert (`log-tail`, Grafana detector, `s05`–`s09` Falco rules) whose own `scenario` equals the attributed scenario counts as designated (covering `"Grafana Anonymous Dashboard Access"` alongside login for S7) | ensure all designated alerts from multi-title lab detectors count toward scenario detection | none (smoke runs only, not analysed) |
| 2026-11-16 | F10 (report): updated `linux_run/check_run.py` so the `"S5 fired for lab service"` warning and S5 source-IP summary skip alerts attributed to another scenario as `attack_collateral` | avoid flagging cross-scenario DB collateral traffic as S5 false positives | none (smoke runs only, not analysed) |
| 2026-11-16 | Corrected Section 2 E1 host description from Ubuntu VM to Kali VM (kernel 6.12.13, Docker, Falco 0.45.0) | documentation accuracy matching actual E1 host environment | none (documentation only) |
| 2026-11-16 | Updated Section 7 P2 to report false alarms for container processes and host processes separately while keeping totals as defined | separate host background noise from container false alarms without changing P2 totals | none (applies to P2 analysis reporting) |
| 2026-11-16 | Kali desktop screen locker disabled on the E1 VM, and no desktop interaction during captures; the benign-only smoke run `20261116T062058Z` had 10 host alerts from `xfce4-screensaver` when the screen was unlocked | prevent spurious host desktop-session alerts during captures | none (smoke runs only, not analysed) |
| 2026-11-19 | First E1 capture attempt aborted and restarted: the VM crashed when drive C: on the Windows host filled up; after reboot the Falco system service was running (now disabled); linux_run/set_subnet.sh had lost its execute bit (now restored). Docker images are pruned after every run. | infrastructure | none kept; partial folders moved out of eval/runs |
| 2026-11-19 | F11 (report): updated `linux_run/check_run.py` to compute the per-scenario `matched` column from `designated_rule == true` and `attribution` in attack, and fall back to `container.image.repository` / `container.id` in the collateral display | report accurate designated match counts for multi-title lab detectors (e.g. `S7` showing both designated alerts in `20261119T104620Z`) | label/report only; raw captures unchanged; applied to all E1 captures with `eval/reattribute.py` |
| 2026-11-19 | F12 (attribution): updated `eval/attribute.py` so alerts with empty/`None` `container.name` and a non-`"host"` `container.id` use `container.image.repository` (or `container.id`) as a non-lab container identifier and receive `attack_collateral` inside a scenario window | classify helper-container alerts (e.g. 7 `Launch Sensitive Mount Container` alerts from S5's `psql` helper with `container.name=None` in `20261119T104620Z`) as collateral rather than unattributed | label/report only; raw captures unchanged; applied to all E1 captures with `eval/reattribute.py` |
| 2026-11-19 | F13 (relabel tool): added `eval/reattribute.py` to rebuild `alerts_attributed.jsonl`, `baseline1_results.json` scoring, and `run_report.txt` from saved `alerts.jsonl`, `scenario_windows.json`, `benign_actions.jsonl`, and `ground_truth.json` without touching raw files, backing up old files to `*.prev` and printing before/after attribution counts | reproducibly apply updated labelling and report logic to existing captures without re-running or altering raw capture logs | label/report only; raw captures unchanged; applied to all E1 captures with `eval/reattribute.py` |
| 2026-11-19 | eval/reattribute.py was not run on the E1 captures (2b50188): their labels come from the A4f logic at 3906e50. A4g changes no E1 label (every helper-container alert in E1 has a container name); only the run_report.txt matched column would differ, and reports are not used in any analysis. | correction to the three A4g rows above | none |
| 2026-11-20 | A2a: added `env/E1.env` and `env/E2.env`, `linux_run/set_env.sh`, shared `linux_run/lab_env.{sh,py}` loaders, and parameterized compose/service/attack/benign/reset/baseline scripts plus `S7` detector | prepare configurable E2 deployment while preserving E1 behavior and frozen rules, knowledge, weights, calibrator, thresholds, gate rules, and `ground_truth.json` | existing E1 captures unaffected; `./linux_run/set_env.sh E1` leaves `docker-compose.yml`, Falco rules, and E1 knowledge hash identical to `2b50188` |
| 2026-11-20 | A2a: updated `eval/attribute.py` (and `eval/reattribute.py`) to read `container_prefix` from `run_manifest.txt`, and updated `eval/harness.py` `write_run_manifest` to record `env_id`, all env profile values, `host_os`, `kernel`, `docker_version`, and `falco_version` | ensure E2/E3 captures (`smx-*`) map cleanly to logical `ground_truth.json` targets and preserve full environment provenance per run | label/metadata plumbing only; E1 attribution outputs unchanged (`container_prefix: sentinelmesh` default) |
| 2026-11-20 | Filled Section 2 E2 configuration row and added the Section 7 P3 E1-frozen vs regenerated knowledge note in `docs/PLAN_ENV2.md` | document concrete E2 profile values and primary/secondary P3 evaluation protocol | plan documentation only; none on captures |
| 2026-11-21 | F14 (benign limit): `linux_run/benign_workload.sh` runs every benign action under `timeout 90` (`BENIGN_ACTION_TIMEOUT`); a cut-off action is still logged with its real `start`/`end` and `"timed_out": true` | E2 smoke run `20261121T140409Z`: `pkg_index_update` (`apk update` in the database container) ran up to 372 s | none (smoke run only, not analysed) |
| 2026-11-21 | F15 (harness): `eval/harness.py` `run_attack_scripts` waits up to 150 s (was 60 s, then fired anyway) for the benign busy file; if it is still present the run stops with "benign action still running; window not opened" and no window is opened; the wait per scenario is recorded as `busy_wait_s` in `scenario_windows.json` | in `20261121T140409Z` 6 windows (S4, S5, S6, S7, S9, S16) opened while a benign action was still running; S5 and S16 got 6 ambiguous alerts | none (smoke run only, not analysed) |
| 2026-11-21 | F16 (report): `linux_run/check_run.py` warns if any scenario has `busy_wait_s` > 60 or if the number of `pause` entries in `benign_actions.jsonl` differs from the number of windows | `20261121T140409Z` logged only 24 pause entries for 29 windows | none (smoke run only, not analysed) |
| 2026-11-21 | E2 host: fwupd and fwupd-refresh.timer masked during captures; smoke run 20261121T140409Z had 3 host alerts from fwupd (1 'Potential Local Privilege Escalation via Environment Variables Misuse', 2 'Unexpected UDP Traffic') | prevent spurious host alerts from firmware-update activity during captures | none (smoke run only, not analysed) |
| 2026-11-26 | F14b (`linux_run/benign_workload.sh`): added in-container `timeout -s KILL 85` (`BENIGN_ACTION_INNER_TIMEOUT`, derived as `BENIGN_ACTION_TIMEOUT - 5` by default) to `do_pkg_index_update` (`apk update` in database) and `do_pg_dump` (`pg_dump` in webapp), keeping outer `timeout 90` and marking exit `124` or `137` as `timed_out` | host `timeout 90 docker exec` only terminates the client on the host, letting `apk update` / `pg_dump` continue inside the container after the benign busy file clears | none on E1 captures or frozen files; keeps E2 `pkg_index_update`/`pg_dump` bounded inside containers |
| 2026-11-26 | Verified E2 database healthcheck in `docker-compose.yml`: `linux_run/set_env.sh E2` rewrites `POSTGRES_DB=smx`, `POSTGRES_PASSWORD=smx_pg_9d4e8a2f7c1b6305`, and `pg_isready -U postgres -d smx` from `env/E2.env` with no E1-only value (`pg_isready` uses no password and `pg_hba.conf` is `trust`); left `docker-compose.yml` unchanged | confirm `"container smx-database is unhealthy"` from the E2 smoke test is not caused by an E1-only value in the healthcheck | none; `docker-compose.yml` remains byte-identical to `2b50188` under E1 |
| 2026-11-28 | A2b-2 (`linux_run/set_env.sh`, `linux_run/set_subnet.sh`): preserved each rewritten file's original permission bits via `chmod --reference` before replacing (with in-place fallback) instead of `mktemp`'s `0600` replacing target files | on the E2 VM after `./linux_run/set_env.sh E2`, `init.sql` (and other rewritten bind-mounted files) had mode `0600`, causing `psql: error: /docker-entrypoint-initdb.d/init.sql: Permission denied`, an empty lab database, and `smx-database` unhealthy on first start | none on frozen files, rules, or E1 captures; rewritten files stay world-readable (`0644`/`0755`) under `E2` and `E1` |
| 2026-11-28 | F17 (helper images; failed-attack-action fix allowed after smoke test): pinned `attack_scripts/scenario5_db_connection.sh` to `postgres:15-alpine@sha256:23799e521dee9265a8b388ecf3bc0f1eaa34b95be67f5a76af4f8f6adb44c720` (matching `services/database/Dockerfile`), pre-pulled both S5 and S29 (`docker-compose.debug.yml`) helper images in `reset_lab.sh`, and made `linux_run/preflight.sh` fail if either image is missing locally | E2 smoke run `20261127T193535Z` (`fa2abcb`): S5 did not fire because `scenario5_db_connection.sh` pulled `postgres:15-alpine` inside its 33 s window and failed silently without connecting; E1 used the unpinned `postgres:15-alpine` tag, and the S5 alert is raised on the database side, so the helper image version does not affect it | none on prior E1 captures or frozen rules/knowledge; future E2/E3 runs avoid mid-window pulls |
| 2026-11-28 | F18 (harness & reporting): `eval/harness.py` records each attack script's exit code as `rc` in `scenario_windows.json` (`124` on timeout), `linux_run/check_run.py` warns on any non-zero `rc`, and `attack_scripts/scenario5_db_connection.sh` now exits non-zero when `psql` / `docker run` fails | in E2 smoke run `20261127T193535Z`, S5's failed image pull printed success and exited cleanly, leaving no signal in `scenario_windows.json` or `run_report.txt` | harness/report & S5 failure propagation only; no effect on E1 scoring |
| 2026-11-28 | F19 (harness shutdown & lock cleanup): `eval/harness.py` `stop_benign_workload` waits up to 95 s for `attack.lock.busy` to clear so any active benign action finishes and logs (with `benign_workload.sh` writing `benign_actions.jsonl` before removing `.busy`) before stopping `benign_workload`, and always unlinks `attack.lock` and `attack.lock.busy` | in E2 smoke run `20261127T193535Z`, two `apk update` alerts in `smx-database` at `19:44:48` stayed unattributed and `attack.lock.busy` remained in the run folder because the harness killed `benign_workload.sh` mid-action | shutdown/labelling completeness only; no effect on prior E1 captures |
| 2026-11-29 | F20 (harness script limit): raised the per-script timeout in `eval/harness.py` (`ATTACK_SCRIPT_TIMEOUT_SECONDS`) from 30 s to 90 s for all attack scripts (keeping `rc=124` reporting on `TimeoutExpired`), and recorded `attack_script_timeout_s: 90` in `run_manifest.txt` | E2 smoke run `20261127T202338Z` (`0ce6a67`): every scenario fired and the only warning was `S10` `rc=124` because the 30 s limit stopped `scenario10_chain.sh`; all 5 stages fired (`S1` 20:32:13, `S3` :15, `S4` :17, `S9` :19, `S8` :42), where `S8`'s outbound request took ~23 s on E2 (~8 s on E1) | harness timeout and manifest metadata only; E1 captures unaffected |
| 2026-11-30 | E2 capture script (runbook Part 7) was started twice. The first start produced 5 attack captures (20261129T162428Z, 163515Z, 164609Z, 165646Z, 170726Z) and stopped before the sixth; the cause was not recorded. The script was then restarted from the beginning. The second, uninterrupted run (20261129T172449Z to 193303Z: 6 attack captures over subnets 172.18, 10.40 and 172.28, and 2 benign-only captures of 60 min) is the E2 dataset. The first-attempt captures are kept outside the repository and are not analysed; the choice depends only on which run was complete. | E2 run procedure | first-attempt folders listed here |
| 2026-11-30 | Independent annotation (section 6, analysis P7) not carried out: no annotators outside the project were available. Ground truth for S11-S29 stays the Falco maintainers' rule tags (section 3), assigned outside the team, and the external Atomic Red Team evaluation uses Atomic's own technique labels; S1-S10 keep the team's labels as in the earlier study. The ambiguous cases in section 4 are reported without annotator votes. annotation/PROTOCOL.md is kept for a later round. | no external annotators available | all new ENV2 captures (P7 omitted; ground truth unaffected) |
| 2026-11-30 | E2 host noise: snap-confine (15 host alerts in 20261129T175843Z) and cupsd (3 'Write below etc' alerts in the benign captures) are Ubuntu background services; for E3, comparable background services are disabled during captures. | host background noise in E2 captures and capture hygiene for E3 | E2 captures (as recorded); future E3 captures |
| 2026-11-30 | E3 runs rootful Podman instead of rootless containers (section 2). | `docs/E3_ASSESSMENT.md`: host Falco runs as `root` while rootless Podman isolates user namespaces, per-user systemd socket/linger/cgroups, and lacks real capabilities for `S29` (`CAP_SYS_ADMIN` mount), `S15` (`AF_PACKET`/`NET_RAW`), `S14` (`ptrace` under hardening), and `S20`/`S24` userns plumbing | future E3 captures (generalization across Podman/`crun`/Netavark + Fedora preserved without rootless failures) |
| 2026-11-30 | E3 keeps `docker` CLI and `docker compose` v2 as clients talking to Podman's Docker-compatible API at `/run/podman/podman.sock` (`DOCKER_HOST=unix:///run/podman/podman.sock`); `podman-compose` is not used. Container engine and runtime remain Podman (`crun`, Netavark/Aardvark-dns). | avoids `podman-compose` Compose-spec quirks (`depends_on: condition: service_healthy`, `external: true` networks) and avoids rewriting 25+ CLI scripts while still running every container under Podman | future E3 captures |
| 2026-11-30 | E3 host is Fedora 43 Workstation on kernel `6.17.1-300.fc43`, locked with `excludepkgs=kernel*` in `/etc/dnf/dnf.conf` before the first update. | Falco `0.45.0` (`libs 0.26.0`) `modern_ebpf` fails BPF verification on post-mid-2026 kernels carrying Linux commit `77515ab12e49` (`falcosecurity/libs#3118`; fixed only in Falco `0.45.1`), which includes Fedora 43's updated `7.3` kernel (`7.0.0-44` and `6.8.0-151` also failed) | future E3 VM setup and captures |
| 2026-11-30 | A3a (E3 profile): added `env/E3.env`, exported `DOCKER_HOST=unix:///run/podman/podman.sock` when `CONTAINER_ENGINE=podman` across `linux_run/lab_env.{sh,py}`, `eval/harness.py`, and `detection/log-tail/scenario7_detector.py`, added E3 `:ro,Z` SELinux bind mounts and Podman digest handling in `linux_run/set_env.sh` / `reset_lab.sh` / `attack_scripts/scenario5_db_connection.sh` (keeping E1 and E2 byte-identical), and updated `linux_run/preflight.sh` + `eval/harness.py` / `linux_run/run_linux_baseline.sh` to validate Podman/Falco-plugin state and record `podman_version`, `selinux_mode`, and `falco_plugin_engines` in `run_manifest.txt`. | prepare reproducible E3 Fedora/Podman captures without modifying frozen Falco rules, knowledge generator/knowledge, DAHR weights, calibrator, thresholds, gate rules, `eval/ground_truth.json`, `env/E1.env`, or `env/E2.env` | future E3 captures; E1/E2 unchanged |
| 2026-11-30 | E3 host noise: before running E3 captures on Fedora 43 Workstation, disable/mask comparable background services — `packagekit.service` / `packagekit-offline-update.service` (PackageKit), `dnf-makecache.timer`, `cups.service` / `cups.socket` / `cups-browsed.service`, GNOME Software auto-updates/autostart, `abrtd.service` / `abrt-*.service` (ABRT), and `fwupd.service` / `fwupd-refresh.timer` — and disable the desktop screen locker/idle sleep with no desktop interaction during captures. | prevent spurious host background alerts in Fedora Workstation captures (following the E2 `snap-confine` / `cupsd` / `fwupd` host-noise entries) | future E3 captures |
| 2026-12-01 | E3 first capture attempt (Fedora VM) stopped at the start of run 5 when the host's internet connection went off around 18:40-18:50 UTC on 2026-11-30; each run rebuilds the lab images, which needs the internet. The partial runs 20261130T175127Z, 20261130T180623Z, 20261130T182317Z and 20261130T183805Z were moved off the repository, kept in E3_first_attempt.zip, and are not analysed. All 8 E3 captures were then rerun from the start. | E3 run procedure / incomplete first attempt after internet loss | first-attempt folders listed here (not analysed) |
| 2026-12-01 | Commit 81128db added only an E3_SHA256SUMS.txt computed over the whole repository by mistake (the folder list was empty), and no capture folders. The next commit (4bb1359) adds the 8 E3 capture folders with a corrected E3_SHA256SUMS.txt (118 files). History was not rewritten. | provenance / checksum correction after incomplete commit | E3 dataset (4bb1359; 81128db retained without rewrite) |
| 2026-12-01 | E3 captures (Fedora 43, kernel 6.17.1-300.fc43, rootful Podman 5.6.2, ce61504): Falco reported 0 dropped events in all 8 runs (`20261130T185926Z`, `20261130T191443Z`, `20261130T192801Z`, `20261130T194049Z`, `20261130T195343Z`, `20261130T200636Z`, `20261130T201906Z`, `20261130T212449Z`); in all 6 attack runs only S20 and S26 did not fire. | E3 capture quality and detection summary | all 8 E3 captures |
| 2026-12-01 | Knowledge hash check: the earlier verify_a1a.py script was not kept, so its value 2b58b014... cannot be reproduced. Reference is now tools/knowledge_hash.py: 9 detectors, ec31b0b93e551026427cdb558348a4a7a51e784ae4ddb9fabd817595419e51eb at freeze-before-env2, 79ce78a and 52a11ac (Linux). Since the E1 captures (2b50188), eval/ground_truth.json, sentinelmesh_x/ and the Falco rules are unchanged; the only detection change is the S7 detector reading its container name from the environment profile (A2a). | provenance / reproducible generated-knowledge hash script | all ENV2 analysis runs (`tools/knowledge_hash.py`) |
| 2026-12-01 | E3 environment findings (A3b, `4bb1359`): (1) stock Falco rule `Change thread namespace` (`T1611`) fires on `crun` (`crun ... exec ... --detach <id>`) during Podman health checks and `docker exec` (`18,765` host + `909` container in `20261130T201906Z`; `18,666` host + `1,035` container in `20261130T212449Z`; `2,336–2,624` host + `117–414` container per E3 attack run) because the stock rule's exceptions omit `crun`; (2) lab rule `SentinelMesh Unexpected Outbound Connection` (`s08_exfiltration.yaml`) fires on DNS lookups to Podman/Aardvark-dns at `<subnet>.0.1:53` (`916` and `919` in E3 benign runs; `123–129` per E3 attack run, shifting `6` designated `S8`/`S10` alerts per attack run) because `sentinelmesh_internal_ips` was written for Docker's `127.0.0.11` DNS resolver. Both are **environment findings to report in the paper, not detector changes** (Falco rules and generated knowledge remain unchanged). | document Podman/`crun` and Aardvark-dns measurement artifacts without altering detectors | E3 captures (`4bb1359`); no changes to rules, knowledge, or captures |
| 2026-12-01 | A3b (`F21`–`F23`, labelling/report only): `eval/attribute.py` adds `"infrastructure"` before window/benign/setup logic for container-runtime `proc.name` (`crun`, `runc`, `conmon`, `containerd-shim*`, `netavark`, `aardvark-dns`, `podman`) and lab gateway (`<subnet>.0.1`, read/resolved from `run_manifest.txt`) port `53`, recording matched `infrastructure_clause`/`infrastructure_clauses` with `designated_rule=false`, `false_positive=false`; `linux_run/check_run.py` reports infrastructure counts per rule and ignores `infrastructure` in S8 noise checks; `eval/reattribute.py --dry-run` previews diffs and per-scenario designated-rule changes without writes. Dry-run across all 24 committed captures moves `8` `BPF Program Not Profiled` (`runc`) per E1 attack run (`2b50188`), `4` per E2 attack run (`8336af9`), `2,841–2,884` per E3 attack run (`S8`/`S10` designated changes: `1–2`/`4–5`), and `20,590` / `20,620` per E3 benign run to `infrastructure`. | separate container-runtime and Podman gateway DNS overhead cleanly from attack/collateral/benign metrics | labelling and reporting only; raw and committed capture files unchanged (`eval/runs/*` untouched) |
| 2026-12-01 | A3c: derived attribution files of all 24 E1-E3 captures regenerated with eval/reattribute.py at 6b2411d (A3b infrastructure label). Raw capture files unchanged (checked against E1/E2/E3_SHA256SUMS.txt); original labels remain in git history at 2b50188, 8336af9 and 4bb1359. E1 labels were previously from code before A4g (see 4734eaf); this regeneration also brings them up to the current attribution code. Designated-rule label changes: none in E1 and E2; in E3, 1-2 S8 and 4-5 S10 alerts per attack run moved from attack to infrastructure, all DNS lookups by the attack to the Podman gateway on port 53; S8 and S10 still fire in every run. | regenerate derived attribution/results/report files across E1-E3 captures without touching raw capture files | derived files only (`alerts_attributed.jsonl`, `baseline1_results.json`, `run_report.txt` across 24 E1-E3 captures) |
| 2026-12-01 | E1 run 20261119T143139Z: the benign action pkg_index_update (apk update in sentinelmesh-database) ran from 14:36:24 to 14:53:07 UTC and held the benign workload busy; the harness waited 1,000 s before S19, and the benign workload's 15 minutes ended at 14:53:08. S19 to S29 and S10 (11 windows) therefore ran with no benign workload alongside them, which is why the run has 18 pause entries for 29 windows. Detection and attribution are unaffected. The run is kept; the analysis reports it and checks results with and without it. The 90 s benign action limit added in A2b-4 prevents this; E2 and E3 have 0 timed-out actions. | explain 18 pause entries vs 29 windows in E1 `20261119T143139Z` and document sensitivity-check handling | E1 `20261119T143139Z` kept and included in sensitivity checks; future runs protected by 90 s benign timeout |
| 2026-12-01 | F22b (`linux_run/check_run.py`, report script only): exclude `"infrastructure"` from per-scenario `by` counts in benign-only runs as well as attack runs so Podman gateway-DNS `S8` alerts (`916` in `20261130T201906Z`, `919` in `20261130T212449Z`) no longer trigger `"S8 noisy"`; both E3 benign runs now report `S8 alerts=0` and exit `0` (`CLEAN`). | stop reporting Podman gateway-DNS overhead as `S8` noise in benign-only post-run checks | report script and tests only; no capture files modified |
| 2026-12-01 | A6a: added ATTACK-BERT (basel/ATTACK-BERT, Apache-2.0) and TRAM (CTID multi-label SciBERT, 50 techniques, Apache-2.0) as secondary comparison methods for P3. They are not in the frozen plan; this was decided before any P3 analysis of E1-E3. No frozen item changed. TRAM covers 7 of the 25 study techniques exactly and 16 at parent level; its scores are reported over all alerts and over covered alerts. Model revisions and file checksums are in sentinelmesh_x/baselines/MODELS.json. TRAM is applied with its own procedure from predict_multi_label.ipynb (13-word subsequences, stride 5, maximum score over subsequences); the whole-input version is kept for reference. ATTACK-BERT is also run with the same document windowing as the MiniLM dense_windowed baseline. Both choices were fixed before any E1-E3 analysis. | add external domain-specific comparison baselines ahead of P3 evaluation | secondary comparison baselines only; no frozen components or E1-E3 captures modified |
| 2026-12-01 | A8a: analysis pipeline for E1-E3 captures (analysis_env2/RUNS.json, dataset.py with raw-file SHA-256 verification, P1 detection, P2 false alarms, predictions 3 and 5, sensitivity check without 20261119T143139Z). Outputs written to results_env2/. | compute P1 detection rates, P2 false-alarm rates, and predictions 3 and 5 across all 24 committed E1-E3 captures | analysis code and results only; no frozen components or capture files modified |
