"""Pure alert attribution logic for SentinelMesh ENV2 captures.

Rules (docs/PLAN_ENV2.md):
- An alert inside a scenario window X is attributed to X as:
  - attribution="attack" if it comes from X's target container;
  - attribution="attack_collateral" if it comes from another lab container, from a
    non-lab container that is not "host" (e.g. a helper container), or from the
    host when proc.cmdline or proc.pcmdline contains "attack_scripts/";
  - any other host alert in a window stays "unattributed".
- If an attributed alert inside a window also falls within +/-2 s of a benign
  action on the same container, it is marked attribution="ambiguous" while
  keeping both candidate labels.
- Outside every scenario window, an alert within +/-2 s of a benign action on the
  same container is marked attribution="benign" and counted as a false positive.
- Alerts matching grafana_setup within +/-2 s on dashboard get attribution="setup"
  and are neither attack nor false positive.
- Before window/benign/setup logic, alerts emitted by a container-runtime
  process (proc.name in RUNTIME_PROC_NAMES or containerd-shim*) or targeting the
  lab network's gateway (.0.1 of the run's subnet) on port 53 get
  attribution="infrastructure" and are never attack, attack_collateral, or benign.
- Otherwise an alert outside scenario windows is marked "unattributed".
- An attributed alert keeps X's ground_truth_technique from
  eval/ground_truth.json alongside rule_technique (the firing rule's own
  ATT&CK technique) and designated_rule (whether the firing rule matches X's
  detection.rule_name / expected_title).
- Every alert emitted during a benign-only capture (except setup and
  infrastructure) is marked as a false positive.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from linux_run.lab_env import DEFAULT_ENV, read_prefix_from_manifest  # noqa: E402

DEFAULT_CONTAINER_PREFIX = DEFAULT_ENV["CONTAINER_PREFIX"]

ATTCK_TAG_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
DEFAULT_BENIGN_TOLERANCE_SECONDS = 2.0
NON_BENIGN_LOG_ACTIONS = frozenset({"pause", "resume"})
RUNTIME_PROC_NAMES = frozenset({
    "crun",
    "runc",
    "conmon",
    "netavark",
    "aardvark-dns",
    "podman",
})
RUNTIME_PROC_PREFIXES = ("containerd-shim",)
ATTRIBUTION_VALUES = (
    "attack",
    "attack_collateral",
    "ambiguous",
    "benign",
    "setup",
    "infrastructure",
    "unattributed",
)

_MANIFEST_GATEWAY_RE = re.compile(
    r"^(?:lab_gateway|gateway|LAB_GATEWAY|GATEWAY)\s*[:=]\s*([^\s#]+)",
    re.IGNORECASE,
)
_MANIFEST_SUBNET_RE = re.compile(
    r"^(?:lab_subnet|subnet|LAB_SUBNET|SUBNET)\s*[:=]\s*([^\s#]+)",
    re.IGNORECASE,
)
_MANIFEST_SHA_RE = re.compile(r"^([0-9a-fA-F]{64})\s+(.+?)\s*$")
_S08_NET_RE = re.compile(r'"(\d+\.\d+)\.0\.2"')
_S08_PREF_RE = re.compile(r'container\.name\s+in\s+\("([^"]+)-webapp"')
_SUBNET_HASH_CACHE: Dict[Tuple[str, str, Optional[str]], Optional[str]] = {}


def parse_utc_timestamp(ts: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string or datetime into a UTC datetime."""
    if isinstance(ts, datetime):
        return ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if not isinstance(ts, str) or not ts.strip():
        return None
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _strip_prefix(name: str, prefix: Optional[str]) -> str:
    if not prefix:
        return name
    prefix_dash = prefix if prefix.endswith("-") else f"{prefix}-"
    if name.startswith(prefix_dash):
        return name[len(prefix_dash):]
    return name


def _normalize_container(
    name: Any,
    allow_host: bool = False,
    container_prefix: Optional[str] = DEFAULT_CONTAINER_PREFIX,
) -> str:
    if not name or not isinstance(name, str):
        return ""
    cleaned = name.strip()
    if not cleaned or cleaned in ("<NA>", "unknown"):
        return ""
    if cleaned == "host" and not allow_host:
        return ""
    return _strip_prefix(cleaned, container_prefix)


def _normalize_target_container(
    name: Any,
    container_prefix: Optional[str] = DEFAULT_CONTAINER_PREFIX,
) -> str:
    """Normalize a logical ground_truth target name (always strips legacy 'sentinelmesh-')."""
    norm = _normalize_container(name, allow_host=False, container_prefix=container_prefix)
    if norm and DEFAULT_CONTAINER_PREFIX:
        norm = _strip_prefix(norm, DEFAULT_CONTAINER_PREFIX)
    return norm


def _named_alert_container(alert: Mapping[str, Any]) -> str:
    """Return the explicit container or service name, or '' if absent/unknown."""
    event = alert.get("event")
    if isinstance(event, Mapping):
        cname = event.get("container.name")
        cname_str = str(cname).strip() if cname is not None else ""
        if cname_str and cname_str not in ("<NA>", "unknown"):
            return cname_str
    cont = alert.get("container")
    cont_str = str(cont).strip() if cont is not None else ""
    if cont_str and cont_str not in ("<NA>", "unknown"):
        return cont_str
    service = alert.get("service")
    svc_str = str(service).strip() if service is not None else ""
    if svc_str and svc_str not in ("<NA>", "unknown"):
        return svc_str
    return ""


def _unnamed_container_id(alert: Mapping[str, Any]) -> str:
    """For unnamed non-host containers (container.id present and != 'host'), return repo or id."""
    event = alert.get("event")
    cid = event.get("container.id") if isinstance(event, Mapping) else None
    if cid is None:
        cid = alert.get("container.id")
    cid_str = str(cid).strip() if cid is not None else ""
    if not cid_str or cid_str in ("<NA>", "unknown", "host"):
        return ""
    repo = event.get("container.image.repository") if isinstance(event, Mapping) else None
    if repo is None:
        repo = alert.get("container.image.repository")
    repo_str = str(repo).strip() if repo is not None else ""
    if repo_str and repo_str not in ("<NA>", "unknown", "host"):
        return repo_str
    return cid_str


def alert_container_name(alert: Mapping[str, Any]) -> str:
    """Extract the source container/service identifier from a normalized alert."""
    named = _named_alert_container(alert)
    if named:
        return named
    return _unnamed_container_id(alert)


def container_matches_target(
    alert_container: Any,
    target_container: Any,
    container_prefix: Optional[str] = DEFAULT_CONTAINER_PREFIX,
) -> bool:
    """Check whether an alert's container matches any target in ground truth."""
    norm_alert = _normalize_container(alert_container, container_prefix=container_prefix)
    if not norm_alert or not target_container:
        return False
    targets = [
        _normalize_target_container(part, container_prefix=container_prefix)
        for part in str(target_container).split(",")
    ]
    return norm_alert in {t for t in targets if t}


def _containers_match_benign(
    alert_container: Any,
    action_container: Any,
    container_prefix: Optional[str] = DEFAULT_CONTAINER_PREFIX,
) -> bool:
    """Compare container/host labels between an alert and a benign action entry."""
    norm_alert = _normalize_container(
        alert_container, allow_host=True, container_prefix=container_prefix
    )
    norm_action = _normalize_container(
        action_container, allow_host=True, container_prefix=container_prefix
    )
    return bool(norm_alert and norm_action and norm_alert == norm_action)


def extract_falco_technique(alert: Mapping[str, Any]) -> Optional[str]:
    """Return the first MITRE ATT&CK technique ID from falco_tags, if any."""
    tags = alert.get("falco_tags")
    if tags is None and isinstance(alert.get("event"), Mapping):
        tags = alert["event"].get("tags")
    for tag in tags or []:
        tag_str = str(tag).strip()
        if ATTCK_TAG_RE.match(tag_str):
            return tag_str
    return None


def _is_attack_script_host_alert(alert: Mapping[str, Any]) -> bool:
    """Return True when proc.cmdline or proc.pcmdline references attack_scripts/."""
    event = alert.get("event")
    candidates: List[Any] = [alert.get("proc.cmdline"), alert.get("proc.pcmdline")]
    if isinstance(event, Mapping):
        candidates.extend([event.get("proc.cmdline"), event.get("proc.pcmdline")])
    return any(isinstance(val, str) and "attack_scripts/" in val for val in candidates)


def _rule_matches_spec(alert: Mapping[str, Any], spec: Mapping[str, Any]) -> bool:
    """Check whether an alert's title matches a scenario's detection rule_name or expected_title."""
    title = str(alert.get("title", ""))
    if not title or not isinstance(spec, Mapping):
        return False
    det = spec.get("detection")
    if not isinstance(det, Mapping):
        return False
    rule_name = det.get("rule_name")
    expected_title = det.get("expected_title")
    if rule_name and title == rule_name:
        return True
    if expected_title and title.startswith(expected_title):
        return True
    return False


def infer_rule_technique(
    alert: Mapping[str, Any],
    scenarios: Mapping[str, Any],
) -> Optional[str]:
    """Determine the firing rule's own ATT&CK technique ID.

    - Stock Falco rules: first ATT&CK technique tag (Txxxx / Txxxx.xxx).
    - Lab detectors (s05-s09 Falco rules, log-tail, Grafana detector):
      technique_id of the lab scenario whose detection.rule_name or
      expected_title matches the alert (falling back to log-tail scenario for
      multi-title lab detectors such as S7 anonymous dashboard access).
    """
    falco_tech = extract_falco_technique(alert)
    if falco_tech is not None:
        return falco_tech

    ordered_lab = [
        (sid, spec)
        for sid, spec in sorted(scenarios.items())
        if sid != "S10"
        and isinstance(spec, Mapping)
        and isinstance(spec.get("detection"), Mapping)
        and spec["detection"].get("source") != "falco-stock"
    ]

    title = str(alert.get("title", ""))
    if title:
        for _sid, spec in ordered_lab:
            rule_name = spec["detection"].get("rule_name")
            if rule_name and title == rule_name:
                return spec.get("technique_id")
        for _sid, spec in ordered_lab:
            expected_title = spec["detection"].get("expected_title")
            if expected_title and title.startswith(expected_title):
                return spec.get("technique_id")

    if alert.get("source") == "log-tail":
        scen_id = alert.get("scenario")
        for sid, spec in ordered_lab:
            if sid == scen_id:
                return spec.get("technique_id")

    return None


def _is_lab_detector_alert(alert: Mapping[str, Any]) -> bool:
    """True for alerts emitted by lab detectors (log-tail, Grafana detector, s05-s09 Falco rules).

    The Grafana detector emits via common.emit_alert (source "log-tail"); lab Falco
    rules carry an sN tag, so falco_shim sets a non-empty "scenario" for them, while
    stock Falco rules always get scenario "".
    """
    source = alert.get("source")
    scen = str(alert.get("scenario") or "").strip()
    if not scen:
        return False
    return source in ("log-tail", "falco")


def is_designated_rule(
    alert: Mapping[str, Any],
    scenario_id: Optional[str],
    scenarios: Mapping[str, Any],
) -> bool:
    """Return True when the alert's rule is scenario_id's designated rule.

    A lab-detector alert whose own "scenario" field equals the attributed scenario
    also counts as designated (e.g. both S7 Grafana detector titles).
    """
    if not scenario_id or scenario_id == "unattributed":
        return False
    spec = scenarios.get(scenario_id)
    if not isinstance(spec, Mapping):
        return False
    if (
        _is_lab_detector_alert(alert)
        and str(alert.get("scenario")).strip() == scenario_id
        and isinstance(spec.get("detection"), Mapping)
        and spec["detection"].get("source") != "falco-stock"
    ):
        return True
    if scenario_id == "S10":
        det = spec.get("detection")
        stages = det.get("expected_alerts_in_order") if isinstance(det, Mapping) else None
        stages = stages or []
        comp_sid = alert.get("component_scenario")
        if comp_sid in stages:
            comp_spec = scenarios.get(comp_sid)
            return isinstance(comp_spec, Mapping) and _rule_matches_spec(alert, comp_spec)
        return any(
            isinstance(scenarios.get(st), Mapping) and _rule_matches_spec(alert, scenarios[st])
            for st in stages
        )
    return _rule_matches_spec(alert, spec)


def _windows_at(
    alert_ts: datetime,
    scenario_windows: Mapping[str, Mapping[str, Any]],
    scenarios: Mapping[str, Any],
) -> List[Tuple[str, Mapping[str, Any]]]:
    ordered_windows = sorted(
        scenario_windows.items(),
        key=lambda item: (str((item[1] or {}).get("start", "")), item[0]),
    )
    hits: List[Tuple[str, Mapping[str, Any]]] = []
    for sid, win in ordered_windows:
        if not isinstance(win, Mapping):
            continue
        start_dt = parse_utc_timestamp(win.get("start"))
        end_dt = parse_utc_timestamp(win.get("end"))
        if start_dt is None or end_dt is None:
            continue
        if not (start_dt <= alert_ts <= end_dt):
            continue
        spec = scenarios.get(sid)
        if not isinstance(spec, Mapping):
            continue
        hits.append((sid, spec))
    return hits


def _match_benign_actions(
    alert_ts: datetime,
    alert_cont: str,
    benign_actions: Optional[Sequence[Mapping[str, Any]]],
    tolerance_seconds: float,
    container_prefix: Optional[str] = DEFAULT_CONTAINER_PREFIX,
) -> List[Dict[str, Any]]:
    if not benign_actions:
        return []
    tol = timedelta(seconds=tolerance_seconds)
    matches: List[Dict[str, Any]] = []
    for entry in benign_actions:
        if not isinstance(entry, Mapping):
            continue
        if entry.get("action") in NON_BENIGN_LOG_ACTIONS:
            continue
        b_start = parse_utc_timestamp(entry.get("start"))
        b_end = parse_utc_timestamp(entry.get("end"))
        if b_start is None and b_end is None:
            continue
        b_start = b_start or b_end
        b_end = b_end or b_start
        if not ((b_start - tol) <= alert_ts <= (b_end + tol)):
            continue
        if _containers_match_benign(
            alert_cont, entry.get("container"), container_prefix=container_prefix
        ):
            matches.append(
                {
                    "action": entry.get("action"),
                    "container": entry.get("container"),
                    "start": entry.get("start"),
                    "end": entry.get("end"),
                }
            )
    return matches


def is_container_runtime_proc(proc_name: Any) -> bool:
    """Return True if proc_name identifies a container-runtime helper process."""
    if not isinstance(proc_name, str):
        return False
    cleaned = proc_name.strip()
    if not cleaned or cleaned in ("<NA>", "unknown"):
        return False
    if cleaned in RUNTIME_PROC_NAMES:
        return True
    return any(cleaned.startswith(prefix) for prefix in RUNTIME_PROC_PREFIXES)


def _alert_event_field(alert: Mapping[str, Any], field: str) -> Any:
    event = alert.get("event")
    if isinstance(event, Mapping) and field in event:
        return event.get(field)
    return alert.get(field)


def _is_port_53(port: Any) -> bool:
    if isinstance(port, bool) or port is None:
        return False
    if isinstance(port, int):
        return port == 53
    return str(port).strip() == "53"


def _normalize_subnet_cidr(raw: str) -> Optional[str]:
    cleaned = raw.strip()
    if not cleaned:
        return None
    if re.fullmatch(r"\d+\.\d+", cleaned):
        cleaned = f"{cleaned}.0.0/16"
    elif "/" not in cleaned and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", cleaned):
        cleaned = f"{cleaned}/16"
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError:
        return None
    return str(net)


def _gateway_from_subnet_cidr(subnet_cidr: str) -> Optional[str]:
    try:
        net = ipaddress.ip_network(subnet_cidr, strict=False)
    except ValueError:
        return None
    if net.num_addresses < 2:
        return None
    return str(net.network_address + 1)


def _infer_subnet_from_s08_sha256(
    target_sha256: str,
    manifest_prefix: str,
    s08_path: Optional[Path] = None,
) -> Optional[str]:
    rule_path = s08_path or (_REPO_ROOT / "detection" / "falco-rules" / "s08_exfiltration.yaml")
    if not rule_path.exists():
        return None
    base_text = rule_path.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
    template_sha = hashlib.sha256(base_text.encode("utf-8")).hexdigest()
    cache_key = (target_sha256.lower(), manifest_prefix, template_sha)
    if cache_key in _SUBNET_HASH_CACHE:
        return _SUBNET_HASH_CACHE[cache_key]

    pref_match = _S08_PREF_RE.search(base_text)
    net_match = _S08_NET_RE.search(base_text)
    if not pref_match or not net_match:
        _SUBNET_HASH_CACHE[cache_key] = None
        return None
    cur_pref = pref_match.group(1)
    cur_net = net_match.group(1)

    prefixes: List[str] = []
    for p in (manifest_prefix, DEFAULT_CONTAINER_PREFIX, "sentinelmesh", "smx", "sme3"):
        if p and p not in prefixes:
            prefixes.append(p)

    candidate_nets = (
        [f"172.{b}" for b in range(16, 32)]
        + [f"10.{b}" for b in range(0, 256)]
        + ["192.168"]
    )
    target_lower = target_sha256.lower()
    pref_re = re.compile(rf"{re.escape(cur_pref)}-(webapp|authservice)")
    net_re = re.compile(rf"{re.escape(cur_net)}\.0\.([2-6])")

    found: Optional[str] = None
    for cand_pref in prefixes:
        swapped = pref_re.sub(rf"{cand_pref}-\1", base_text)
        for cand_net in candidate_nets:
            candidate_text = net_re.sub(rf"{cand_net}.0.\1", swapped)
            digest = hashlib.sha256(candidate_text.encode("utf-8")).hexdigest()
            if digest == target_lower:
                found = f"{cand_net}.0.0/16"
                break
        if found is not None:
            break

    _SUBNET_HASH_CACHE[cache_key] = found
    return found


def read_subnet_from_manifest(manifest_path: Union[str, Path]) -> Optional[str]:
    """Read the run's lab subnet CIDR from run_manifest.txt, or infer via s08 hash."""
    path = Path(manifest_path)
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8", errors="ignore")
    s08_sha: Optional[str] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_sub = _MANIFEST_SUBNET_RE.match(line)
        if m_sub:
            norm = _normalize_subnet_cidr(m_sub.group(1))
            if norm:
                return norm
        m_sha = _MANIFEST_SHA_RE.match(line)
        if m_sha and m_sha.group(2).strip().endswith("detection/falco-rules/s08_exfiltration.yaml"):
            s08_sha = m_sha.group(1)
    if s08_sha:
        manifest_prefix = read_prefix_from_manifest(path, default=DEFAULT_CONTAINER_PREFIX)
        return _infer_subnet_from_s08_sha256(s08_sha, manifest_prefix)
    return None


def read_gateway_from_manifest(manifest_path: Union[str, Path]) -> Optional[str]:
    """Return the lab network gateway IP (.0.1 of the run's subnet) from run_manifest.txt."""
    path = Path(manifest_path)
    if not path.exists():
        return None
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        m_gw = _MANIFEST_GATEWAY_RE.match(raw_line.strip())
        if m_gw:
            try:
                return str(ipaddress.ip_address(m_gw.group(1)))
            except ValueError:
                pass
    subnet_cidr = read_subnet_from_manifest(path)
    if subnet_cidr:
        return _gateway_from_subnet_cidr(subnet_cidr)
    return None


def _match_infrastructure(
    alert: Mapping[str, Any],
    lab_gateway: Optional[str] = None,
) -> List[str]:
    """Return matched F21 infrastructure clauses for `alert`, if any."""
    clauses: List[str] = []
    if is_container_runtime_proc(_alert_event_field(alert, "proc.name")):
        clauses.append("runtime_process")
    if lab_gateway:
        fd_sip = _alert_event_field(alert, "fd.sip")
        fd_sport = _alert_event_field(alert, "fd.sport")
        if (
            isinstance(fd_sip, str)
            and fd_sip.strip() == lab_gateway
            and _is_port_53(fd_sport)
        ):
            clauses.append("gateway_dns")
    return clauses


def _resolve_container_prefix(
    container_prefix: Optional[str],
    manifest_path: Optional[Union[str, Path]],
) -> str:
    if container_prefix is not None:
        return container_prefix
    if manifest_path is not None:
        return read_prefix_from_manifest(manifest_path, default=DEFAULT_CONTAINER_PREFIX)
    return DEFAULT_CONTAINER_PREFIX


def _resolve_lab_gateway(
    lab_gateway: Optional[str],
    manifest_path: Optional[Union[str, Path]],
) -> Optional[str]:
    if lab_gateway is not None:
        return lab_gateway or None
    if manifest_path is not None:
        return read_gateway_from_manifest(manifest_path)
    return None


def attribute_alert(
    alert: Mapping[str, Any],
    scenario_windows: Mapping[str, Mapping[str, Any]],
    ground_truth: Mapping[str, Any],
    benign_only: bool = False,
    benign_actions: Optional[Sequence[Mapping[str, Any]]] = None,
    benign_tolerance_seconds: float = DEFAULT_BENIGN_TOLERANCE_SECONDS,
    container_prefix: Optional[str] = None,
    manifest_path: Optional[Union[str, Path]] = None,
    lab_gateway: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a copy of `alert` annotated with scenario & technique attribution.

    Pure function: never mutates `alert`, `scenario_windows`, `ground_truth`,
    or `benign_actions`.
    """
    prefix = _resolve_container_prefix(container_prefix, manifest_path)
    resolved_gateway = _resolve_lab_gateway(lab_gateway, manifest_path)
    out = dict(alert)
    falco_technique = extract_falco_technique(out)
    out["falco_technique"] = falco_technique

    scenarios = ground_truth.get("scenarios", ground_truth)
    out["rule_technique"] = infer_rule_technique(out, scenarios)

    infra_clauses = _match_infrastructure(out, lab_gateway=resolved_gateway)
    if infra_clauses:
        out["attribution"] = "infrastructure"
        out["attributed_scenario"] = "unattributed"
        out["ground_truth_technique"] = None
        out["designated_rule"] = False
        out["false_positive"] = False
        out["infrastructure_clause"] = infra_clauses[0]
        out["infrastructure_clauses"] = infra_clauses
        return out

    alert_ts = parse_utc_timestamp(out.get("timestamp"))
    has_named_cont = bool(_named_alert_container(out))
    alert_cont = alert_container_name(out)
    matched_actions: List[Dict[str, Any]] = []
    if alert_ts is not None and alert_cont:
        matched_actions = _match_benign_actions(
            alert_ts,
            alert_cont,
            benign_actions,
            benign_tolerance_seconds,
            container_prefix=prefix,
        )

    matched_setup = [b for b in matched_actions if b.get("action") == "grafana_setup"]
    if matched_setup:
        out["attribution"] = "setup"
        out["attributed_scenario"] = "unattributed"
        out["ground_truth_technique"] = None
        out["designated_rule"] = False
        out["false_positive"] = False
        out["benign_action"] = "grafana_setup"
        out["benign_actions"] = [b["action"] for b in matched_setup if b.get("action")]
        out["candidate_labels"] = {"setup": matched_setup}
        return out

    if benign_only:
        out["attribution"] = "benign"
        out["attributed_scenario"] = "unattributed"
        out["ground_truth_technique"] = None
        out["designated_rule"] = False
        out["false_positive"] = True
        return out

    matched_benign = [b for b in matched_actions if b.get("action") != "grafana_setup"]
    matching_windows = _windows_at(alert_ts, scenario_windows, scenarios) if alert_ts is not None else []

    matched_sid: Optional[str] = None
    base_attribution: Optional[str] = None
    if matching_windows:
        if has_named_cont:
            for sid, spec in matching_windows:
                if container_matches_target(
                    alert_cont, spec.get("target_container"), container_prefix=prefix
                ):
                    matched_sid = sid
                    base_attribution = "attack"
                    break
        if matched_sid is None:
            norm_cont = _normalize_container(
                alert_cont, allow_host=True, container_prefix=prefix
            )
            if norm_cont and norm_cont != "host":
                matched_sid = matching_windows[0][0]
                base_attribution = "attack_collateral"
            elif _is_attack_script_host_alert(out):
                matched_sid = matching_windows[0][0]
                base_attribution = "attack_collateral"

    if matched_sid is not None:
        gt_tech = scenarios[matched_sid].get("technique_id")
        out["attributed_scenario"] = matched_sid
        out["ground_truth_technique"] = gt_tech
        out["designated_rule"] = is_designated_rule(out, matched_sid, scenarios)
        out["false_positive"] = False
        if matched_benign:
            out["attribution"] = "ambiguous"
            out["benign_action"] = matched_benign[0].get("action")
            out["benign_actions"] = [b["action"] for b in matched_benign if b.get("action")]
            out["candidate_labels"] = {
                "attack": {"scenario": matched_sid, "technique": gt_tech},
                "benign": matched_benign,
            }
        else:
            out["attribution"] = base_attribution
        return out

    out["attributed_scenario"] = "unattributed"
    out["ground_truth_technique"] = None
    out["designated_rule"] = False
    if matching_windows:
        out["attribution"] = "unattributed"
        out["false_positive"] = False
    elif matched_benign:
        out["attribution"] = "benign"
        out["false_positive"] = True
        out["benign_action"] = matched_benign[0].get("action")
        out["benign_actions"] = [b["action"] for b in matched_benign if b.get("action")]
        out["candidate_labels"] = {"benign": matched_benign}
    else:
        out["attribution"] = "unattributed"
        out["false_positive"] = False
    return out


def attribute_alerts(
    alerts: Sequence[Mapping[str, Any]],
    scenario_windows: Mapping[str, Mapping[str, Any]],
    ground_truth: Mapping[str, Any],
    benign_only: bool = False,
    benign_actions: Optional[Sequence[Mapping[str, Any]]] = None,
    benign_tolerance_seconds: float = DEFAULT_BENIGN_TOLERANCE_SECONDS,
    container_prefix: Optional[str] = None,
    manifest_path: Optional[Union[str, Path]] = None,
    lab_gateway: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Pure batch wrapper around `attribute_alert`."""
    prefix = _resolve_container_prefix(container_prefix, manifest_path)
    resolved_gateway = _resolve_lab_gateway(lab_gateway, manifest_path) or ""
    return [
        attribute_alert(
            a,
            scenario_windows,
            ground_truth,
            benign_only=benign_only,
            benign_actions=benign_actions,
            benign_tolerance_seconds=benign_tolerance_seconds,
            container_prefix=prefix,
            lab_gateway=resolved_gateway,
        )
        for a in alerts
    ]


def _summarize_single_view(alerts_view: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    by_scenario: Dict[str, int] = {}
    by_attribution: Dict[str, int] = {k: 0 for k in ATTRIBUTION_VALUES}
    unattributed = 0
    false_positives = 0
    tag_mismatches = 0
    setup_count = 0
    infrastructure_count = 0

    for a in alerts_view:
        att = a.get("attribution") or "unattributed"
        by_attribution[att] = by_attribution.get(att, 0) + 1
        if att == "setup":
            setup_count += 1
        elif att == "infrastructure":
            infrastructure_count += 1
        if a.get("false_positive"):
            false_positives += 1
        sid = a.get("attributed_scenario", "unattributed")
        if sid == "unattributed":
            unattributed += 1
        else:
            by_scenario[sid] = by_scenario.get(sid, 0) + 1
            gt_tech = a.get("ground_truth_technique")
            falco_tech = a.get("falco_technique")
            if gt_tech and falco_tech and gt_tech != falco_tech:
                tag_mismatches += 1

    total = len(alerts_view)
    return {
        "total_alerts": total,
        "attributed_count": total - unattributed,
        "unattributed_count": unattributed,
        "setup_count": setup_count,
        "infrastructure_count": infrastructure_count,
        "false_positive_count": false_positives,
        "tag_mismatches": tag_mismatches,
        "by_scenario": by_scenario,
        "by_attribution": by_attribution,
    }


def summarize_attribution(attributed_alerts: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Summarize attribution counts, reporting ambiguous alerts excluded and as attack."""
    as_attack = _summarize_single_view(attributed_alerts)
    excluded = _summarize_single_view(
        [a for a in attributed_alerts if a.get("attribution") != "ambiguous"]
    )
    by_att = as_attack["by_attribution"]
    return {
        **as_attack,
        "attack_count": by_att.get("attack", 0),
        "attack_collateral_count": by_att.get("attack_collateral", 0),
        "ambiguous_count": by_att.get("ambiguous", 0),
        "benign_count": by_att.get("benign", 0),
        "setup_count": by_att.get("setup", 0),
        "infrastructure_count": by_att.get("infrastructure", 0),
        "ambiguous_excluded": excluded,
        "ambiguous_as_attack": as_attack,
    }
