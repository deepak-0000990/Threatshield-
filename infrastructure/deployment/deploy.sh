#!/usr/bin/env bash
# Threatshield Production Deployment Script
# Merges persistent VPS stack env (${DEPLOY_DIR}/.env) with CI-supplied ephemeral
# ${DEPLOY_DIR}/.env.deploy, validates Compose config, pulls immutable GHCR tags,
# applies safe migrations, verifies API/DB/Redis/worker health, and rolls back
# automatically to the previous known-good tag on any failure.

set -euo pipefail

DEPLOY_DIR="${1:-/opt/threatshield}"
COMPOSE_FILE="${DEPLOY_DIR}/infrastructure/docker/docker-compose.yml"
STACK_ENV_FILE="${DEPLOY_DIR}/.env"
DEPLOY_ENV_FILE="${DEPLOY_DIR}/.env.deploy"
STATE_FILE="${DEPLOY_DIR}/.last_good_tag"
SCRIPT_DIR="${DEPLOY_DIR}/infrastructure/deployment"

if [[ ! -f "${STACK_ENV_FILE}" ]]; then
  echo "ERROR: Missing persistent VPS stack environment file: ${STACK_ENV_FILE}" >&2
  echo "Expected keys: POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB, REDIS_PASSWORD, GRAFANA_ADMIN_USER, GRAFANA_ADMIN_PASSWORD" >&2
  exit 1
fi

if [[ ! -f "${DEPLOY_ENV_FILE}" ]]; then
  echo "ERROR: Missing runtime deployment environment file: ${DEPLOY_ENV_FILE}" >&2
  exit 1
fi

if [[ ! -f "${COMPOSE_FILE}" ]]; then
  echo "ERROR: Missing Compose file: ${COMPOSE_FILE}" >&2
  exit 1
fi

umask 077
MERGED_ENV_FILE="$(mktemp "${DEPLOY_DIR}/.env.merged.XXXXXX")"
cat "${STACK_ENV_FILE}" > "${MERGED_ENV_FILE}"
printf '\n' >> "${MERGED_ENV_FILE}"
cat "${DEPLOY_ENV_FILE}" >> "${MERGED_ENV_FILE}"
chmod 600 "${MERGED_ENV_FILE}"

cleanup() {
  rm -f "${MERGED_ENV_FILE}" "${DEPLOY_ENV_FILE}"
}

# Load merged variables safely without printing secrets.
set -a
# shellcheck disable=SC1090
source "${MERGED_ENV_FILE}"
set +a

: "${IMAGE_REGISTRY:?IMAGE_REGISTRY must be set}"
: "${IMAGE_TAG:?IMAGE_TAG must be set}"
: "${REGISTRY_USERNAME:?REGISTRY_USERNAME must be set}"
: "${REGISTRY_TOKEN:?REGISTRY_TOKEN must be set}"
: "${DATABASE_URL:?DATABASE_URL must be set}"
: "${REDIS_URL:?REDIS_URL must be set}"
: "${JWT_SECRET:?JWT_SECRET must be set}"
: "${POSTGRES_USER:?POSTGRES_USER must be set in ${STACK_ENV_FILE}}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD must be set in ${STACK_ENV_FILE}}"
: "${POSTGRES_DB:?POSTGRES_DB must be set in ${STACK_ENV_FILE}}"
: "${REDIS_PASSWORD:?REDIS_PASSWORD must be set in ${STACK_ENV_FILE}}"
: "${GRAFANA_ADMIN_USER:?GRAFANA_ADMIN_USER must be set in ${STACK_ENV_FILE}}"
: "${GRAFANA_ADMIN_PASSWORD:?GRAFANA_ADMIN_PASSWORD must be set in ${STACK_ENV_FILE}}"

# Reject mutable tags.
if [[ "${IMAGE_TAG}" == "latest" ]]; then
  cleanup
  echo "ERROR: Refusing to deploy mutable 'latest' tag." >&2
  exit 1
fi

PREVIOUS_TAG=""
if [[ -f "${STATE_FILE}" ]]; then
  PREVIOUS_TAG="$(cat "${STATE_FILE}")"
fi

rollback_on_failure() {
  local exit_code=$?
  echo "ERROR: Deployment of tag '${IMAGE_TAG}' failed (exit ${exit_code})." >&2
  if [[ -n "${PREVIOUS_TAG}" && "${PREVIOUS_TAG}" != "${IMAGE_TAG}" ]]; then
    echo "Triggering automatic rollback to previous known-good tag: ${PREVIOUS_TAG}" >&2
    "${SCRIPT_DIR}/rollback.sh" "${DEPLOY_DIR}" "${PREVIOUS_TAG}" "${MERGED_ENV_FILE}" || true
  else
    echo "No previous known-good tag recorded; manual intervention required." >&2
  fi
  cleanup
  exit "${exit_code}"
}
trap rollback_on_failure ERR
trap cleanup EXIT

echo "[1/6] Logging in to container registry (${IMAGE_REGISTRY})..."
printf '%s' "${REGISTRY_TOKEN}" | docker login ghcr.io --username "${REGISTRY_USERNAME}" --password-stdin

echo "[2/6] Validating Docker Compose configuration..."
docker compose --env-file "${MERGED_ENV_FILE}" -f "${COMPOSE_FILE}" config --quiet

echo "[3/6] Pulling immutable images for tag '${IMAGE_TAG}'..."
docker compose --env-file "${MERGED_ENV_FILE}" -f "${COMPOSE_FILE}" pull api worker

echo "[4/6] Ensuring PostgreSQL and Redis are running and applying safe migrations..."
docker compose --env-file "${MERGED_ENV_FILE}" -f "${COMPOSE_FILE}" up -d postgres redis
"${SCRIPT_DIR}/healthcheck.sh" "${DEPLOY_DIR}" --infra-only "${MERGED_ENV_FILE}"

if [[ -d "${DEPLOY_DIR}/backend/database/migrations" ]]; then
  for migration in "${DEPLOY_DIR}"/backend/database/migrations/*.sql; do
    echo "Applying migration: $(basename "${migration}")"
    docker compose --env-file "${MERGED_ENV_FILE}" -f "${COMPOSE_FILE}" exec -T postgres \
      psql -v ON_ERROR_STOP=1 -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" < "${migration}"
  done
fi

echo "[5/6] Deploying api, worker, nginx, prometheus, and grafana..."
docker compose --env-file "${MERGED_ENV_FILE}" -f "${COMPOSE_FILE}" up -d --remove-orphans

echo "[6/6] Verifying full stack health (API, DB, Redis, worker)..."
"${SCRIPT_DIR}/healthcheck.sh" "${DEPLOY_DIR}" full "${MERGED_ENV_FILE}"

# Record known-good tag; cleanup trap removes ephemeral credential files.
printf '%s\n' "${IMAGE_TAG}" > "${STATE_FILE}"
chmod 600 "${STATE_FILE}"

echo "SUCCESS: Threatshield deployed with immutable tag '${IMAGE_TAG}'."
