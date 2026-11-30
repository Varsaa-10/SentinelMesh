#!/bin/bash
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../linux_run/lab_env.sh
. "$ROOT/linux_run/lab_env.sh"

echo "========================================="
echo "Scenario 5 - Unauthorized DB Connection"
echo "========================================="

NET_NAME=$(docker network ls --filter "name=^${LAB_NET_NAME}$" --format '{{.Name}}' 2>/dev/null | head -n1 || true)
if [ -z "$NET_NAME" ]; then
    NET_NAME="${LAB_NET_NAME}"
fi

S5_IMAGE="postgres:15-alpine@sha256:23799e521dee9265a8b388ecf3bc0f1eaa34b95be67f5a76af4f8f6adb44c720"
if [ "${CONTAINER_ENGINE:-docker}" = "podman" ]; then
    S5_FQIN="docker.io/library/postgres@sha256:23799e521dee9265a8b388ecf3bc0f1eaa34b95be67f5a76af4f8f6adb44c720"
    if ! docker image inspect "$S5_IMAGE" >/dev/null 2>&1 && docker image inspect "$S5_FQIN" >/dev/null 2>&1; then
        S5_IMAGE="$S5_FQIN"
    fi
fi

docker run --rm \
    --network "$NET_NAME" \
    "$S5_IMAGE" \
    psql \
        -h "$DATABASE_CONTAINER" \
        -U "$DB_USER" \
        -d "$DB_NAME" \
        -c "\dt"
rc=$?

echo
if [ "$rc" -ne 0 ]; then
    echo "[x] Connection attempt failed (rc=${rc})." >&2
    exit "$rc"
fi
echo "[✓] Connection attempt completed."
