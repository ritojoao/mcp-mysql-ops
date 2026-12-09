#!/usr/bin/env bash
# Record real-server fixtures for tests/test_real_fixtures.py from throwaway containers.
#
#   scripts/record-fixtures.sh            # mysql:8.4, then mariadb:11.8, one container at a time
#   IMAGES=mariadb:11.8 scripts/record-fixtures.sh
#
# Output: tests/fixtures/real/{mysql84,mariadb118}/<tool>.json. The recorder
# (scripts/record_fixtures.py) wraps Session, logs every statement as sql, args and rows, and
# scrubs secrets, hostnames, IP addresses and SQL literals before writing. Nothing is recorded
# from a server you did not start here: the container is created, filled with a small sample
# schema and removed by this script.
#
# Preflight, same rules as scripts/test-docker.sh (exit 3, no container started):
#   MIN_FREE_GB (default 3 when both images are cached, else 5) free on FREE_PATH (default /c)
#   images must already be cached; this script never pulls.
# Cleanup (trap EXIT, also on failure): the container (--rm plus rm -f), its network, its
# anonymous volumes, untagged images (`docker image prune -f`; PRUNE_DANGLING=0 skips) and, when
# present, `fstrim -v /` (FSTRIM=0 skips). Named volumes and other containers are never touched.
# DOCKER overrides the docker command (e.g. DOCKER="wsl -d Ubuntu -e docker").
set -euo pipefail

DOCKER=${DOCKER:-docker}
IMAGES=${IMAGES:-"mysql:8.4 mariadb:11.8"}
PORT=${PORT:-13316}
ROOT_PW=${ROOT_PW:-root-test-only}
PREFIX=prova-mysql-ops-rec
NAME=$PREFIX-db
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT_ROOT=${OUT_ROOT:-$HERE/tests/fixtures/real}
TMPFS_SIZE=${TMPFS_SIZE:-1g}
DB_MEMORY=${DB_MEMORY:-1536m}

d() { $DOCKER "$@"; }

# Preflight: disk first, then images. Nothing below starts a container.
if [ -z "${MIN_FREE_GB:-}" ]; then
  if $DOCKER image inspect mysql:8.4 >/dev/null 2>&1 && $DOCKER image inspect mariadb:11.8 >/dev/null 2>&1; then
    MIN_FREE_GB=3
  else
    MIN_FREE_GB=5
  fi
fi
FREE_PATH=${FREE_PATH:-/c}
[ -d "$FREE_PATH" ] || FREE_PATH=/mnt/c
if [ "$MIN_FREE_GB" != 0 ] && command -v df >/dev/null 2>&1; then
  FREE_KB=$(df -Pk "$FREE_PATH" 2>/dev/null | awk 'NR==2{print $4}' || true)
  if [ -n "${FREE_KB:-}" ] && [ "$FREE_KB" -lt $((MIN_FREE_GB * 1024 * 1024)) ]; then
    echo "only $((FREE_KB / 1024 / 1024)) GB free on $FREE_PATH; need MIN_FREE_GB=$MIN_FREE_GB" >&2
    exit 3
  fi
fi
for image in $IMAGES; do
  case "$image" in
    mysql:8.4|mariadb:11.8) ;;
    *) echo "only mysql:8.4 and mariadb:11.8 are supported, got $image" >&2; exit 3 ;;
  esac
  if ! d image inspect "$image" >/dev/null 2>&1; then
    echo "image $image is not cached locally; refusing to pull (pull it manually)" >&2
    exit 3
  fi
done

own_volumes() {
  d inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"\n"}}{{end}}{{end}}' \
    "$NAME" 2>/dev/null | grep -E '^[0-9a-f]{64}$' || true
}

cleanup() {
  local vols
  vols=$(own_volumes)
  d rm -f "$NAME" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  [ -z "$vols" ] || d volume rm $vols >/dev/null 2>&1 || true
}

trim_filesystem() {
  [ "${FSTRIM:-1}" = 1 ] || return 0
  local exec_prefix=""
  case "$DOCKER" in
    "wsl "*" -e docker") exec_prefix="${DOCKER% -e docker} -u root -e" ;;
  esac
  # shellcheck disable=SC2086
  if ! $exec_prefix fstrim --version >/dev/null 2>&1; then
    echo "fstrim not found; skipping filesystem trim" >&2
    return 0
  fi
  # shellcheck disable=SC2086
  $exec_prefix fstrim -v / >&2 || echo "fstrim failed (needs root); continuing" >&2
}

on_exit() {
  cleanup
  [ "${PRUNE_DANGLING:-1}" != 1 ] || d image prune -f >/dev/null 2>&1 || true
  trim_filesystem
}
trap on_exit EXIT
cleanup

record_one() {
  local image=$1 label cli pw_env
  case "$image" in
    mariadb*) label=mariadb118; cli=mariadb; pw_env=MARIADB_ROOT_PASSWORD ;;
    *)        label=mysql84;    cli=mysql;   pw_env=MYSQL_ROOT_PASSWORD ;;
  esac
  local mem=()
  [ "$DB_MEMORY" = 0 ] || mem=(--memory "$DB_MEMORY" --memory-swap "$DB_MEMORY")
  # --rm and a tmpfs datadir: nothing survives the container
  d run -d --rm --pull never --name "$NAME" -p "127.0.0.1:$PORT:3306" \
    --log-driver "${LOG_DRIVER:-none}" ${mem[@]+"${mem[@]}"} \
    --tmpfs "/var/lib/mysql:rw,size=$TMPFS_SIZE" --tmpfs /tmp:rw,size=256m \
    -e "$pw_env=$ROOT_PW" "$image" --server-id=1 --log-bin=binlog --binlog-format=ROW >/dev/null
  local ready=0
  for _ in $(seq 1 120); do
    if d exec "$NAME" "$cli" -h127.0.0.1 -uroot "-p$ROOT_PW" -N -e "SELECT 1" >/dev/null 2>&1; then
      ready=1; break
    fi
    sleep 1
  done
  if [ "$ready" != 1 ]; then
    echo "timeout waiting for $image" >&2
    return 1
  fi
  export MYSQL_TEST_HOST=127.0.0.1 MYSQL_TEST_PORT=$PORT MYSQL_TEST_ROOT_PASSWORD=$ROOT_PW
  if command -v uv >/dev/null 2>&1; then
    uv run python -I "$HERE/scripts/record_fixtures.py" "$label" "$OUT_ROOT/$label"
  else
    python -I "$HERE/scripts/record_fixtures.py" "$label" "$OUT_ROOT/$label"
  fi
  cleanup  # one container at a time
}

for image in $IMAGES; do
  record_one "$image"
done
echo "fixtures written under $OUT_ROOT" >&2
