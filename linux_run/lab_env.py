"""Shared Python loader for active SentinelMesh environment profiles (.env / env/E1.env)."""

from __future__ import annotations

from contextlib import contextmanager
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, MutableMapping, Optional, Union

REPO_ROOT = Path(__file__).resolve().parents[1]

PODMAN_SOCK_PATH = "/run/podman/podman.sock"
PODMAN_DOCKER_HOST = f"unix://{PODMAN_SOCK_PATH}"
_DEFAULT_FALCO_CONTAINER_ENGINES = (
    "containerd",
    "cri",
    "docker",
    "podman",
    "bpm",
    "libvirt_lxc",
    "lxc",
)

DEFAULT_ENV: Dict[str, str] = {
    "ENV_ID": "E1",
    "CONTAINER_ENGINE": "docker",
    "COMPOSE_PROJECT_NAME": "sentinelmesh",
    "CONTAINER_PREFIX": "sentinelmesh",
    "LAB_NET_NAME": "sentinelmesh_net",
    "WEBAPP_CONTAINER": "sentinelmesh-webapp",
    "AUTHSERVICE_CONTAINER": "sentinelmesh-authservice",
    "DATABASE_CONTAINER": "sentinelmesh-database",
    "LOGCOLLECTOR_CONTAINER": "sentinelmesh-logcollector",
    "DASHBOARD_CONTAINER": "sentinelmesh-dashboard",
    "PROXY_CONTAINER": "sentinelmesh-proxy",
    "NGROK_CONTAINER": "sentinelmesh-ngrok",
    "DEBUG_CONTAINER": "sentinelmesh-debug",
    "WEBAPP_PORT": "5000",
    "AUTHSERVICE_PORT": "5001",
    "POSTGRES_PORT": "5432",
    "GRAFANA_PORT": "3000",
    "FLUENTD_PORT": "24224",
    "LOG_DIR": "/var/log/sentinelmesh",
    "DB_NAME": "sentinelmesh",
    "DB_USER": "postgres",
    "DB_PASS": "postgres",
    "JWT_SECRET": "sentinelmesh-secret-key",
    "TEST_USER": "testuser",
    "TEST_PASS": "testpass",
    "AUTH_DEFAULT_USER": "admin",
    "AUTH_DEFAULT_PASS": "admin123",
    "GRAFANA_ADMIN_USER": "admin",
    "GRAFANA_ADMIN_PASS": "admin",
}

_MANIFEST_PREFIX_RE = re.compile(
    r"^(?:container_prefix:\s*|CONTAINER_PREFIX=)(.+?)\s*$"
)


def parse_env_file(path: Path) -> Dict[str, str]:
    """Parse KEY=VALUE pairs from a .env file in order, ignoring comments/blanks."""
    values: Dict[str, str] = {}
    if not path.exists():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def resolve_active_env_file(repo_root: Optional[Union[str, Path]] = None) -> Optional[Path]:
    """Return the active env file path: SM_ENV_FILE, root .env, or env/E1.env."""
    selected = os.environ.get("SM_ENV_FILE", "").strip()
    if selected:
        sel_path = Path(selected)
        if sel_path.exists():
            return sel_path
    root = Path(repo_root) if repo_root is not None else REPO_ROOT
    dot_env = root / ".env"
    if dot_env.exists():
        return dot_env
    e1_env = root / "env" / "E1.env"
    if e1_env.exists():
        return e1_env
    return None


def load_lab_env(
    repo_root: Optional[Union[str, Path]] = None,
    env_file: Optional[Union[str, Path]] = None,
) -> Dict[str, str]:
    """Return active environment values merged over E1 defaults."""
    env = dict(DEFAULT_ENV)
    target = Path(env_file) if env_file is not None else resolve_active_env_file(repo_root)
    if target is not None:
        env.update(parse_env_file(target))
    prefix = env["CONTAINER_PREFIX"]
    env.setdefault("COMPOSE_PROJECT_NAME", prefix)
    env.setdefault("LAB_NET_NAME", f"{prefix}_net")
    engine = (env.get("CONTAINER_ENGINE") or "docker").strip() or "docker"
    env["CONTAINER_ENGINE"] = engine
    if engine == "podman":
        env["DOCKER_HOST"] = env.get("DOCKER_HOST") or PODMAN_DOCKER_HOST
    else:
        env.pop("DOCKER_HOST", None)
    env["WEBAPP_URL"] = f"http://127.0.0.1:{env['WEBAPP_PORT']}"
    env["AUTHSERVICE_URL"] = f"http://127.0.0.1:{env['AUTHSERVICE_PORT']}"
    env["GRAFANA_URL"] = f"http://127.0.0.1:{env['GRAFANA_PORT']}"
    return env


def apply_lab_env(
    lab_env: Mapping[str, str],
    environ: Optional[MutableMapping[str, str]] = None,
) -> MutableMapping[str, str]:
    """Apply CONTAINER_ENGINE and DOCKER_HOST (only under Podman) to a process mapping."""
    target = os.environ if environ is None else environ
    engine = (lab_env.get("CONTAINER_ENGINE") or "docker").strip() or "docker"
    target["CONTAINER_ENGINE"] = engine
    if engine == "podman":
        target["DOCKER_HOST"] = lab_env.get("DOCKER_HOST") or PODMAN_DOCKER_HOST
    elif target.get("DOCKER_HOST") == PODMAN_DOCKER_HOST:
        target.pop("DOCKER_HOST", None)
    return target


@contextmanager
def lab_env_context(lab_env: Mapping[str, str]) -> Iterator[None]:
    """Temporarily apply lab_env's CONTAINER_ENGINE / DOCKER_HOST to os.environ."""
    saved: Dict[str, Optional[str]] = {
        key: os.environ.get(key) for key in ("CONTAINER_ENGINE", "DOCKER_HOST")
    }
    try:
        apply_lab_env(lab_env, os.environ)
        yield
    finally:
        for key, old_val in saved.items():
            if old_val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old_val


def inspect_falco_container_plugin(
    config_dir: Optional[Union[str, Path]] = None,
    podman_socket: str = PODMAN_SOCK_PATH,
) -> Dict[str, Any]:
    """Inspect Falco YAML configs for the container plugin and its Podman engine settings."""
    try:
        import yaml
    except ImportError:
        return {
            "found_config": False,
            "loaded": False,
            "plugin_configured": False,
            "podman_enabled": False,
            "podman_socket_match": False,
            "podman_sockets": [],
            "engines": [],
            "source_mode": "unavailable",
            "config_files": [],
            "summary": "unavailable (PyYAML missing)",
        }

    base = Path(config_dir) if config_dir is not None else Path(os.environ.get("FALCO_CONFIG_DIR") or "/etc/falco")
    files: list[Path] = []
    main_cfg = base / "falco.yaml"
    if main_cfg.is_file():
        files.append(main_cfg)
    dropin_dir = base / "config.d"
    if dropin_dir.is_dir():
        files.extend(
            sorted(
                p for p in dropin_dir.iterdir()
                if p.is_file() and p.suffix in (".yaml", ".yml")
            )
        )

    if not files:
        return {
            "found_config": False,
            "loaded": False,
            "plugin_configured": False,
            "podman_enabled": False,
            "podman_socket_match": False,
            "podman_sockets": [],
            "engines": [],
            "source_mode": "unavailable",
            "config_files": [],
            "summary": f"unavailable (no config in {base})",
        }

    load_plugins: list[str] = []
    plugin_configured = False
    merged_init: Dict[str, Any] = {}
    for cfg_path in files:
        try:
            doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, Mapping):
            continue
        lp = doc.get("load_plugins")
        if isinstance(lp, list):
            load_plugins = [str(item) for item in lp if item is not None]
        plugins_list = doc.get("plugins")
        if isinstance(plugins_list, list):
            for entry in plugins_list:
                if not isinstance(entry, Mapping) or entry.get("name") != "container":
                    continue
                plugin_configured = True
                init_cfg = entry.get("init_config")
                if isinstance(init_cfg, Mapping):
                    for k, v in init_cfg.items():
                        if k == "engines" and isinstance(v, Mapping):
                            cur_engines = dict(merged_init.get("engines") or {})
                            for ek, ev in v.items():
                                cur_engines[str(ek)] = dict(ev) if isinstance(ev, Mapping) else ev
                            merged_init["engines"] = cur_engines
                        else:
                            merged_init[k] = v

    loaded = "container" in load_plugins
    raw_engines = merged_init.get("engines")
    if isinstance(raw_engines, Mapping) and raw_engines:
        source_mode = "explicit"
        enabled_engines = [
            str(eng)
            for eng, cfg in raw_engines.items()
            if (cfg if isinstance(cfg, Mapping) else {}).get("enabled", True) is not False
        ]
        podman_cfg = raw_engines.get("podman")
        podman_enabled = bool(
            loaded
            and plugin_configured
            and isinstance(podman_cfg, Mapping)
            and podman_cfg.get("enabled", True) is not False
        )
        explicit_sockets = (
            [str(s) for s in (podman_cfg.get("sockets") or []) if s]
            if isinstance(podman_cfg, Mapping)
            else []
        )
        if explicit_sockets:
            podman_sockets = explicit_sockets
            podman_socket_match = podman_enabled and (podman_socket in explicit_sockets)
        else:
            podman_sockets = [f"{podman_socket} (default)"] if podman_enabled else []
            podman_socket_match = podman_enabled
    else:
        source_mode = "default"
        enabled_engines = list(_DEFAULT_FALCO_CONTAINER_ENGINES) if (loaded and plugin_configured) else []
        podman_enabled = bool(loaded and plugin_configured)
        podman_sockets = (
            [f"{podman_socket} (default)", "/run/user/*/podman/podman.sock (default)"]
            if podman_enabled
            else []
        )
        podman_socket_match = podman_enabled

    summary = (
        f"container(loaded={'yes' if loaded else 'no'}; "
        f"mode={source_mode}; "
        f"engines={','.join(enabled_engines) or 'none'}; "
        f"podman_sockets={','.join(podman_sockets) or 'none'})"
    )
    return {
        "found_config": True,
        "loaded": loaded,
        "plugin_configured": plugin_configured,
        "podman_enabled": podman_enabled,
        "podman_socket_match": podman_socket_match,
        "podman_sockets": podman_sockets,
        "engines": enabled_engines,
        "source_mode": source_mode,
        "config_files": [str(p) for p in files],
        "summary": summary,
    }


def read_prefix_from_manifest(
    manifest_or_run_dir: Optional[Union[str, Path]],
    default: str = "sentinelmesh",
) -> str:
    """Read CONTAINER_PREFIX / container_prefix from run_manifest.txt, else return default."""
    if manifest_or_run_dir is None:
        return default
    p = Path(manifest_or_run_dir)
    if p.is_dir():
        p = p / "run_manifest.txt"
    if not p.exists():
        return default
    for line in p.read_text(encoding="utf-8").splitlines():
        m = _MANIFEST_PREFIX_RE.match(line.strip())
        if m and m.group(1):
            return m.group(1).strip()
    return default
