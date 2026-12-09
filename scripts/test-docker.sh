#!/usr/bin/env bash
# Run the integration suite against a throwaway MySQL/MariaDB in Docker.
#
#   DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh
#   DB_IMAGE=mariadb:11.8 scripts/test-docker.sh
#
# DOCKER overrides the docker command (e.g. DOCKER="wsl -d Ubuntu -e docker").
# Containers use --rm, tmpfs datadirs (/var/lib/mysql and /tmp) and --log-driver "${LOG_DRIVER:-none}";
# everything is removed on exit, even on failure. tmpfs is page cache charged to the container,
# so an unbounded datadir can grow until the WSL VM runs out of memory and takes every
# container with it: the datadir tmpfs is capped (TMPFS_SIZE, default 1g, /tmp 256m) and each
# container has a memory limit (DB_MEMORY, default 1536m; use DB_MEMORY=0 for none).
#
# Preflight (before any container starts, exit 3 on failure):
#   MIN_FREE_GB (default 3 when both mysql:8.4 and mariadb:11.8 are cached locally, else 5)
#                            free space required on FREE_PATH (default /c)
#   image must already be cached; PULL_OK=1 allows a pull. Only mysql:8.4 and mariadb:11.8
#   are supported without PULL_OK=1.
# On exit (trap EXIT, also on failure) this run's own containers, network and anonymous volumes are
# removed, then untagged images (`docker image prune -f`, PRUNE_DANGLING=0 to skip) and, when the
# fstrim binary exists, `fstrim -v /` (FSTRIM=0 to skip); with no fstrim it prints one line and goes on.
# Volumes are never pruned.
set -euo pipefail

DOCKER=${DOCKER:-docker}
DB_IMAGE=${DB_IMAGE:-mysql:8.4}
WITH_REPLICA=${WITH_REPLICA:-0}
SRC_PORT=${SRC_PORT:-13306}
REP_PORT=${REP_PORT:-13307}
ROOT_PW=${ROOT_PW:-root-test-only}
PREFIX=prova-mysql-ops
NET=$PREFIX-net
SRC=$PREFIX-src
REP=$PREFIX-rep

d() { $DOCKER "$@"; }

# Preflight: disk first, then image. Nothing below starts a container.
if [ -z "${MIN_FREE_GB:-}" ]; then
  if $DOCKER image inspect mysql:8.4 >/dev/null 2>&1     && $DOCKER image inspect mariadb:11.8 >/dev/null 2>&1; then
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
PULL_OK=${PULL_OK:-0}
if ! d image inspect "$DB_IMAGE" >/dev/null 2>&1; then
  if [ "$PULL_OK" != 1 ]; then
    case "$DB_IMAGE" in
      mysql:8.4|mariadb:11.8) hint="pull it manually or set PULL_OK=1" ;;
      *) hint="only mysql:8.4 and mariadb:11.8 are supported; set PULL_OK=1 to pull anyway" ;;
    esac
    echo "image $DB_IMAGE is not cached locally; refusing to pull ($hint)" >&2
    exit 3
  fi
  echo "PULL_OK=1: pulling $DB_IMAGE" >&2
  d pull "$DB_IMAGE" >&2
fi

# Anonymous volumes (64 hex chars) mounted by this run's own containers, read before removal.
own_volumes() {
  d inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"
"}}{{end}}{{end}}'     "$SRC" "$REP" 2>/dev/null | grep -E '^[0-9a-f]{64}$' || true
}

cleanup() {
  local vols
  vols=$(own_volumes)
  d rm -f "$SRC" "$REP" >/dev/null 2>&1 || true
  d network rm "$NET" >/dev/null 2>&1 || true
  # shellcheck disable=SC2086
  [ -z "$vols" ] || d volume rm $vols >/dev/null 2>&1 || true
}
# Untagged (dangling) images left by this run; never `-a`, never volumes, never other containers.
prune_dangling_images() {
  [ "${PRUNE_DANGLING:-1}" = 1 ] || return 0
  d image prune -f >/dev/null 2>&1 || true
}

# Give freed blocks back to the host disk (the WSL vhdx only grows). fstrim often is not
# installed in the distro, so look for it first and say once that the step is skipped.
trim_filesystem() {
  [ "${FSTRIM:-1}" = 1 ] || return 0
  local exec_prefix="" where="this host"
  case "$DOCKER" in
    "wsl "*" -e docker") exec_prefix="${DOCKER% -e docker} -u root -e"; where="the WSL distro" ;;
  esac
  # shellcheck disable=SC2086
  # (probe by running the binary: `command -v` needs a quoted `sh -c`, which wsl.exe mangles)
  if ! $exec_prefix fstrim --version >/dev/null 2>&1; then
    echo "fstrim not found in $where; skipping filesystem trim" >&2
    return 0
  fi
  # shellcheck disable=SC2086
  $exec_prefix fstrim -v / >&2 || echo "fstrim failed in $where (needs root); continuing" >&2
}

on_exit() {
  cleanup
  prune_dangling_images
  trim_filesystem
}
trap on_exit EXIT
cleanup

case "$DB_IMAGE" in
  mariadb*) FLAVOR=mariadb; CLI=mariadb; PW_ENV=MARIADB_ROOT_PASSWORD ;;
  *)        FLAVOR=mysql;   CLI=mysql;   PW_ENV=MYSQL_ROOT_PASSWORD ;;
esac
TAG=${DB_IMAGE#*:}
case "$FLAVOR:$TAG" in
  mysql:5.7*) MODE=legacy ;;
  mysql:*)    MODE=modern ;;
  mariadb:*)  MODE=mariadb ;;
esac

server_args() {
  local id=$1
  local args=(--server-id="$id" --log-bin=binlog --binlog-format=ROW)
  # slow log to mysql.slow_log for test_slow_log_integration.py: set here, as server flags,
  # never through SET GLOBAL from the product
  args+=(--slow-query-log=ON --log-output=TABLE --long-query-time=0)
  if [ "$FLAVOR" = mariadb ]; then
    args+=(--performance-schema=ON --log-slave-updates=ON
           --performance-schema-instrument=wait/lock/metadata/sql/mdl=ON
           --performance-schema-consumer-events-statements-current=ON --performance-schema-consumer-events-statements-history-long=ON)
  else
    args+=(--gtid-mode=ON --enforce-gtid-consistency=ON
           --performance-schema-consumer-events-statements-current=ON --performance-schema-consumer-events-statements-history-long=ON)
  fi
  printf '%s\n' "${args[@]}"
}

TMPFS_SIZE=${TMPFS_SIZE:-1g}
DB_MEMORY=${DB_MEMORY:-1536m}

start() {
  local name=$1 port=$2 id=$3
  local mem=()
  [ "$DB_MEMORY" = 0 ] || mem=(--memory "$DB_MEMORY" --memory-swap "$DB_MEMORY")
  # shellcheck disable=SC2046
  d run -d ${RUN_RM---rm} --pull never --name "$name" --network "$NET" \
    -p "127.0.0.1:$port:3306" --log-driver "${LOG_DRIVER:-none}" \
    ${mem[@]+"${mem[@]}"} --tmpfs "/var/lib/mysql:rw,size=$TMPFS_SIZE" --tmpfs /tmp:rw,size=256m \
    -e "$PW_ENV=$ROOT_PW" "$DB_IMAGE" $(server_args "$id") >/dev/null
}

sql() {
  local name=$1; shift
  d exec "$name" "$CLI" -h127.0.0.1 -uroot "-p$ROOT_PW" -N -e "$*"
}

wait_ready() {
  local name=$1
  for _ in $(seq 1 120); do
    if sql "$name" "SELECT 1" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "timeout waiting for $name" >&2
  d logs "$name" 2>&1 | tail -30 >&2
  return 1
}

d network create "$NET" >/dev/null
start "$SRC" "$SRC_PORT" 1
[ "$WITH_REPLICA" = 1 ] && start "$REP" "$REP_PORT" 2
wait_ready "$SRC"
echo "source ready: $(sql "$SRC" 'SELECT VERSION()')"

export MYSQL_TEST_HOST=127.0.0.1 MYSQL_TEST_PORT=$SRC_PORT MYSQL_TEST_ROOT_PASSWORD=$ROOT_PW

if [ "$WITH_REPLICA" = 1 ]; then
  wait_ready "$REP"
  sql "$SRC" "CREATE USER IF NOT EXISTS 'repl'@'%' IDENTIFIED BY 'repl-test-only';
              GRANT REPLICATION SLAVE ON *.* TO 'repl'@'%';"
  case "$MODE" in
    modern)
      sql "$REP" "CHANGE REPLICATION SOURCE TO SOURCE_HOST='$SRC', SOURCE_USER='repl',
                  SOURCE_PASSWORD='repl-test-only', SOURCE_AUTO_POSITION=1,
                  GET_SOURCE_PUBLIC_KEY=1; START REPLICA;" ;;
    legacy)
      sql "$REP" "CHANGE MASTER TO MASTER_HOST='$SRC', MASTER_USER='repl',
                  MASTER_PASSWORD='repl-test-only', MASTER_AUTO_POSITION=1; START SLAVE;" ;;
    mariadb)
      sql "$REP" "CHANGE MASTER TO MASTER_HOST='$SRC', MASTER_USER='repl',
                  MASTER_PASSWORD='repl-test-only', MASTER_USE_GTID=slave_pos; START SLAVE;" ;;
  esac
  export MYSQL_TEST_REPLICA_PORT=$REP_PORT
fi

rc=0
if command -v uv >/dev/null 2>&1; then
  uv run python -I -m pytest -v tests "$@" || rc=$?
else
  python -I -m pytest -v tests "$@" || rc=$?
fi
if [ "$rc" != 0 ] && [ "${LOG_DRIVER:-none}" != none ]; then
  d inspect -f '{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}}' "$SRC" >&2 || true
  d logs "$SRC" 2>&1 | tail -60 >&2 || true
fi
exit "$rc"
