#!/usr/bin/env bash
# Run the integration suite against a throwaway MySQL/MariaDB in Docker.
#
#   DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh
#   DB_IMAGE=mariadb:11.8 scripts/test-docker.sh
#
# DOCKER overrides the docker command (e.g. DOCKER="wsl -d Ubuntu -e docker").
# Containers use --rm and tmpfs datadirs; everything is removed on exit, even on failure.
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

cleanup() {
  d rm -f "$SRC" "$REP" >/dev/null 2>&1 || true
  d network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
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

start() {
  local name=$1 port=$2 id=$3
  # shellcheck disable=SC2046
  d run -d --rm --name "$name" --network "$NET" \
    -p "127.0.0.1:$port:3306" --tmpfs /var/lib/mysql:rw \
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

if command -v uv >/dev/null 2>&1; then
  uv run python -I -m pytest -v tests "$@"
else
  python -I -m pytest -v tests "$@"
fi
