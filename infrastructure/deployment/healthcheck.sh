#!/usr/bin/env bash
# Threatshield Stack Health Verification Script
# Checks PostgreSQL, Redis, API (/health/live and /health/ready), and isolated worker status.

set -euo pipefail

DEPLOY_DIR="${1:-/opt/threatshield}"
MODE="${2:-full}"
ENV_FILE="${3:-${DEPLOY_DIR}/.env}"
COMPOSE_FILE="${DEPLOY_DIR}/infrastructure/docker/docker-compose.yml"
MAX_RETRIES="${HEALTHCHECK_RETRIES:-12}"
SLEEP_SECONDS="${HEALTHCHECK_INTERVAL:-5}"

compose_cmd() {
  if [[ -f "${ENV_FILE}" ]]; then
    docker compose --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" "$@"
  else
    docker compose -f "${COMPOSE_FILE}" "$@"
  fi
}

wait_for_check() {
  local name="$1"
  shift
  local attempt=1
  while [[ "${attempt}" -le "${MAX_RETRIES}" ]]; do
    if "$@" >/dev/null 2>&1; then
      echo "OK: ${name}"
      return 0
    fi
    echo "Waiting for ${name} (attempt ${attempt}/${MAX_RETRIES})..."
    sleep "${SLEEP_SECONDS}"
    attempt=$((attempt + 1))
  done
  echo "FAIL: ${name} did not become healthy after ${MAX_RETRIES} attempts." >&2
  return 1
}

wait_for_check "PostgreSQL" \
  compose_cmd exec -T postgres sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
wait_for_check "Redis" \
  compose_cmd exec -T redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping | grep -q PONG'

if [[ "${MODE}" == "--infra-only" ]]; then
  echo "Infrastructure health checks passed."
  exit 0
fi

wait_for_check "API liveness (/health/live)" \
  compose_cmd exec -T api curl --fail --silent http://127.0.0.1:8080/health/live

wait_for_check "API readiness (/health/ready)" \
  compose_cmd exec -T api curl --fail --silent http://127.0.0.1:8080/health/ready

check_worker_running() {
  local cid
  cid="$(compose_cmd ps -q worker)"
  [[ -n "${cid}" ]] && [[ "$(docker inspect --format '{{.State.Running}}' "${cid}")" == "true" ]]
}

wait_for_check "Worker container running" check_worker_running

echo "All Threatshield health checks passed (DB, Redis, API, Worker)."
