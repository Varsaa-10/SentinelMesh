#!/usr/bin/env bash
# preflight.sh — checks everything the Linux Baseline 1 run depends on, BEFORE
# you fire any attacks. Run:  sudo ./linux_run/preflight.sh
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
RULES="$ROOT/detection/falco-rules"
# shellcheck source=./lab_env.sh
if [ -f "$HERE/lab_env.sh" ]; then
  . "$HERE/lab_env.sh"
fi
CONTAINER_ENGINE="${CONTAINER_ENGINE:-docker}"
PODMAN_SOCK="${PODMAN_SOCK:-/run/podman/podman.sock}"
FAIL=0
ok()   { echo "  [ok]   $*"; }
warn() { echo "  [WARN] $*"; }
bad()  { echo "  [FAIL] $*"; FAIL=1; }

echo "== 1. Host tooling"
[ "$(id -u)" -eq 0 ] && ok "running as root" || bad "not root — re-run with sudo"
for t in docker falco stdbuf python3 curl; do
  command -v "$t" >/dev/null && ok "$t found" || bad "$t missing"
done
echo "         falco: $(falco --version 2>/dev/null | head -n1)"
pgrep -x falco >/dev/null && bad "a falco process is already running — stop it" || ok "no stray falco process"

if [ "$CONTAINER_ENGINE" = "podman" ]; then
  command -v podman >/dev/null && ok "podman found ($(podman --version 2>/dev/null | head -n1))" || bad "podman binary missing"
  if docker compose version >/dev/null 2>&1; then
    ok "docker compose v2 found ($(docker compose version 2>/dev/null | head -n1))"
  else
    bad "docker compose v2 missing"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl is-active --quiet podman.socket && ok "podman.socket is active" || bad "podman.socket is not active (run: sudo systemctl enable --now podman.socket)"
  else
    warn "systemctl not found — skipping systemd unit check for podman.socket"
  fi
  [ -S "$PODMAN_SOCK" ] && ok "Podman socket present at $PODMAN_SOCK" || bad "Podman socket missing at $PODMAN_SOCK"
  DOCKER_VER_OUT="$(docker version 2>&1 || true)"
  DOCKER_SERVER_BLOCK="$(printf '%s\n' "$DOCKER_VER_OUT" | sed -n '/^Server:/,$p')"
  [ -n "$DOCKER_SERVER_BLOCK" ] || DOCKER_SERVER_BLOCK="$DOCKER_VER_OUT"
  if docker version >/dev/null 2>&1 && printf '%s\n' "$DOCKER_SERVER_BLOCK" | grep -qi 'podman'; then
    ok "docker version reports a Podman server (DOCKER_HOST=${DOCKER_HOST:-unset})"
  else
    bad "docker version does not report a Podman server (DOCKER_HOST=${DOCKER_HOST:-unset})"
  fi
  if command -v getenforce >/dev/null 2>&1; then
    ok "SELinux mode: $(getenforce 2>/dev/null)"
  elif [ -r /sys/fs/selinux/enforce ]; then
    [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && ok "SELinux mode: Enforcing" || ok "SELinux mode: Permissive"
  else
    warn "SELinux status unavailable (getenforce missing)"
  fi
  if grep -qsE '^[[:space:]]*short-name-mode[[:space:]]*=[[:space:]]*"enforcing"' /etc/containers/registries.conf /etc/containers/registries.conf.d/*.conf 2>/dev/null; then
    warn "Podman short-name-mode is 'enforcing' — ensure unqualified base image pulls/builds use 'permissive' or docker.io in /etc/containers/registries.conf"
  fi
  if falco --list-plugins 2>/dev/null | grep -qiE '^Name:[[:space:]]*container\b'; then
    ok "Falco reports container plugin loaded (--list-plugins)"
  else
    bad "Falco --list-plugins did not report 'container' plugin loaded"
  fi
  PLUGIN_ENGINE_INFO="$(PYTHONPATH="$ROOT" python3 - "$PODMAN_SOCK" <<'PYEOF'
import json, sys
from linux_run.lab_env import inspect_falco_container_plugin
sock = sys.argv[1]
info = inspect_falco_container_plugin(podman_socket=sock)
print(json.dumps(info))
PYEOF
  )"
  PLUGIN_SUMMARY="$(printf '%s' "$PLUGIN_ENGINE_INFO" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("summary","unknown"))' 2>/dev/null || echo "unknown")"
  echo "         falco plugin engines: $PLUGIN_SUMMARY"
  if printf '%s' "$PLUGIN_ENGINE_INFO" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("podman_enabled") and d.get("podman_socket_match") else 1)' 2>/dev/null; then
    ok "Falco container plugin enables podman engine for $PODMAN_SOCK"
  else
    bad "Falco container plugin does not enable podman engine for $PODMAN_SOCK ($PLUGIN_SUMMARY)"
  fi
fi

echo "== 2. Falco rule files compile"
for f in "$RULES"/s0*.yaml; do
  if falco -V "$f" >/tmp/falco_validate.out 2>&1; then ok "$(basename "$f")"
  else bad "$(basename "$f") failed validation:"; sed 's/^/           /' /tmp/falco_validate.out | head -15; fi
done

echo "== 3. Lab containers and static IPs"
declare -A WANT=( [sentinelmesh-database]=172.30.0.2 [sentinelmesh-logcollector]=172.30.0.3
                  [sentinelmesh-webapp]=172.30.0.4 [sentinelmesh-authservice]=172.30.0.5
                  [sentinelmesh-dashboard]=172.30.0.6 )
for c in "${!WANT[@]}"; do
  got="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$c" 2>/dev/null | awk '{print $1}')"
  if [ -z "$got" ]; then
    got="$(docker inspect -f '{{.NetworkSettings.IPAddress}}' "$c" 2>/dev/null | awk '{print $1}')"
  fi
  [ -z "$got" ] && { bad "$c not running"; continue; }
  [ "$got" = "${WANT[$c]}" ] && ok "$c = $got" || bad "$c has $got, expected ${WANT[$c]}"
done
SUBNET="$(docker network inspect sentinelmesh_net -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | awk '{print $1}')"
if [ -z "$SUBNET" ] && [ "$CONTAINER_ENGINE" = "podman" ]; then
  SUBNET="$(docker network inspect sentinelmesh_net -f '{{range .Subnets}}{{.Subnet}} {{end}}' 2>/dev/null | awk '{print $1}')"
fi
if [ -z "$SUBNET" ] && [ "$CONTAINER_ENGINE" = "podman" ]; then
  SUBNET="$( (docker network inspect sentinelmesh_net 2>/dev/null || podman network inspect sentinelmesh_net 2>/dev/null || true) | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
items = data if isinstance(data, list) else [data]
for obj in items:
    if not isinstance(obj, dict):
        continue
    for cfg in ((obj.get("IPAM") or {}).get("Config") or []):
        if isinstance(cfg, dict) and (cfg.get("Subnet") or cfg.get("subnet")):
            print(cfg.get("Subnet") or cfg.get("subnet"))
            sys.exit(0)
    for sub in (obj.get("Subnets") or obj.get("subnets") or []):
        if isinstance(sub, dict) and (sub.get("Subnet") or sub.get("subnet")):
            print(sub.get("Subnet") or sub.get("subnet"))
            sys.exit(0)
' 2>/dev/null | head -n1)"
fi
[ "$SUBNET" = "172.30.0.0/16" ] && ok "network subnet $SUBNET" || bad "network subnet is '$SUBNET', expected 172.30.0.0/16"

echo "== 4. Rule IP lists match the live lab"
grep -q '"172.30.0.4", "172.30.0.5"' "$RULES/s05_db_access.yaml" \
  && ok "s05 allowlist = webapp .4 + authservice .5" || bad "s05 allowlist does not match webapp/authservice IPs"
if grep -q "sentinelmesh_internal_ips" "$RULES/s08_exfiltration.yaml"; then ok "s08 excludes the 172.30.0.0/16 lab subnet"
else bad "s08 still excludes the OLD subnets — patch detection/falco-rules/s08_exfiltration.yaml"; fi

echo "== 5. Log paths the tailer will read"
LOGDIR="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/log/sentinelmesh"}}{{.Source}}{{end}}{{end}}' sentinelmesh-webapp 2>/dev/null)"
if [ -z "$LOGDIR" ] || [ ! -d "$LOGDIR" ]; then bad "cannot resolve the log_data volume on the host"
else
  ok "log volume on host: $LOGDIR"
  for n in webapp_events.log auth_events.log; do
    [ -f "$LOGDIR/$n" ] && ok "$n exists" || warn "$n not created yet (wrapper pre-touches it)"
  done
  printf 'WEBAPP_LOG=%s/webapp_events.log\nAUTH_LOG=%s/auth_events.log\n' "$LOGDIR" "$LOGDIR" > "$HERE/.paths.env"
fi

echo "== 6. Grafana logging env"
GENV="$(docker exec sentinelmesh-dashboard env 2>/dev/null)"
for v in GF_LOG_LEVEL=debug GF_LOG_MODE=console GF_SERVER_ROUTER_LOGGING=true; do
  echo "$GENV" | grep -qx "$v" && ok "$v" || bad "$v missing on sentinelmesh-dashboard"
done

echo "== 7. Health"
curl -sf http://127.0.0.1:5000/health >/dev/null && ok "webapp /health" || bad "webapp /health"
curl -sf http://127.0.0.1:5001/health >/dev/null && ok "authservice /health" || bad "authservice /health"
curl -sf -o /dev/null http://127.0.0.1:3000/api/health && ok "grafana /api/health" || bad "grafana /api/health"

echo "== 8. Attack helper images"
S5_HELPER_IMAGE="postgres:15-alpine@sha256:23799e521dee9265a8b388ecf3bc0f1eaa34b95be67f5a76af4f8f6adb44c720"
S29_DEBUG_IMAGE="alpine:3.19@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1"
for img in "$S5_HELPER_IMAGE" "$S29_DEBUG_IMAGE"; do
  if docker image inspect "$img" >/dev/null 2>&1; then
    ok "attack helper image present: $img"
  elif [ "${CONTAINER_ENGINE:-docker}" = "podman" ]; then
    fqin_digest="docker.io/library/${img%%:*}@${img#*@}"
    if docker image inspect "$fqin_digest" >/dev/null 2>&1; then
      ok "attack helper image present: $fqin_digest"
    else
      bad "missing attack helper image: $img / $fqin_digest (run docker pull $fqin_digest or ./reset_lab.sh)"
    fi
  else
    bad "missing attack helper image: $img (run docker pull $img or ./reset_lab.sh)"
  fi
done

echo
[ $FAIL -eq 0 ] && echo "PREFLIGHT PASSED" || echo "PREFLIGHT FAILED — fix the [FAIL] lines."
exit $FAIL
