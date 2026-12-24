#!/usr/bin/env bash
# Throwaway MySQL with a lock pile-up, inspected through the MCP server. See README.md here.
#
# DOCKER overrides the docker command, DEMO_IMAGE the server image (must already be pulled),
# DEMO_NAME the container name. The container is removed on exit, also on failure.
set -euo pipefail

DOCKER=${DOCKER:-docker}
DEMO_IMAGE=${DEMO_IMAGE:-mysql:8.4}
DEMO_NAME=${DEMO_NAME:-mysql-ops-demo-$$}
export DEMO_ROOT_PASSWORD=demo-only-root
HERE=$(cd "$(dirname "$0")" && pwd)

if ! $DOCKER image inspect "$DEMO_IMAGE" >/dev/null 2>&1; then
  echo "image $DEMO_IMAGE is not cached locally; run: docker pull $DEMO_IMAGE" >&2
  exit 3
fi
if $DOCKER container inspect "$DEMO_NAME" >/dev/null 2>&1; then
  echo "container $DEMO_NAME already exists; set DEMO_NAME to another name" >&2
  exit 3
fi

cleanup() { $DOCKER rm -f -v "$DEMO_NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT TERM

$DOCKER run -d --rm --pull never --name "$DEMO_NAME" --memory 1g --tmpfs /var/lib/mysql \
  -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD="$DEMO_ROOT_PASSWORD" "$DEMO_IMAGE" >/dev/null
DEMO_PORT=$($DOCKER port "$DEMO_NAME" 3306/tcp | head -n 1)
export DEMO_PORT=${DEMO_PORT##*:}

cd "$HERE/../.."
uv run --locked python "$HERE/demo.py"
