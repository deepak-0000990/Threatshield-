#!/usr/bin/env bash
# Threatshield Production Rollback Script
# Reverts api and worker containers to a specified previous known-good immutable tag
# and verifies full stack health. Works both mid-deploy (given a merged env file)
# and standalone using persistent ${DEPLOY_DIR}/.env.

set -euo pipefail

DEPLOY_DIR="${1:-/opt/threatshield}"
TARGET_TAG="${2:-}"
ENV_OVERRIDE_FILE="${3:-}"
COMPOSE_FILE="${DEPLOY_DIR}/infrastructure/docker/docker-compose.yml"
STATE_FILE="${DEPLOY_DIR}/.last_good_tag"
STACK_ENV_FILE="${DEPLOY_DIR}/.env"
DEPLOY_ENV_FILE="${DEPLOY_DIR}/.env.deploy"
SCRIPT_DIR="${DEPLOY_DIR}/infrastructure/deployment"

if [[ -z "${TARGET_TAG}" ]]; then
  if [[ -f "${STATE_FILE}" ]]; then
    TARGET_TAG="$(cat "${STATE_FILE}")"
  else
    echo "ERROR: No target tag provided and no ${STATE_FILE} found." >&2
    exit 1
  fi
fi

if [[ "${TARGET_TAG}" == "latest" ]]; then
  echo "ERROR: Refusing to roll back to mutable 'latest' tag." >&2
  exit 1
fi

if [[ ! -f "${COMPOSE_FILE}" ]]; then
  echo "ERROR: Missing Compose file: ${COMPOSE_FILE}" >&2
  exit 1
fi

TEMP_ENV_FILE=""
cleanup() {
  if [[ -n "${TEMP_ENV_FILE}" ]]; then
    rm -f "${TEMP_ENV_FILE}"
  fi
}
trap cleanup EXIT

if [[ -n "${ENV_OVERRIDE_FILE}" && -f "${ENV_OVERRIDE_FILE}" ]]; then
  ACTIVE_ENV_FILE="${ENV_OVERRIDE_FILE}"
elif [[ -f "${STACK_ENV_FILE}" && -f "${DEPLOY_ENV_FILE}" ]]; then
  umask 077
  TEMP_ENV_FILE="$(mktemp "${DEPLOY_DIR}/.env.rollback.XXXXXX")"
  cat "${STACK_ENV_FILE}" > "${TEMP_ENV_FILE}"
  printf '\n' >> "${TEMP_ENV_FILE}"
  cat "${DEPLOY_ENV_FILE}" >> "${TEMP_ENV_FILE}"
  chmod 600 "${TEMP_ENV_FILE}"
  ACTIVE_ENV_FILE="${TEMP_ENV_FILE}"
elif [[ -f "${STACK_ENV_FILE}" ]]; then
  ACTIVE_ENV_FILE="${STACK_ENV_FILE}"
else
  echo "ERROR: No usable environment file found (checked ${ENV_OVERRIDE_FILE}, ${DEPLOY_ENV_FILE}, ${STACK_ENV_FILE})." >&2
  exit 1
fi

echo "Rolling back Threatshield api and worker to immutable tag '${TARGET_TAG}'..."

IMAGE_TAG="${TARGET_TAG}" docker compose --env-file "${ACTIVE_ENV_FILE}" -f "${COMPOSE_FILE}" pull api worker
IMAGE_TAG="${TARGET_TAG}" docker compose --env-file "${ACTIVE_ENV_FILE}" -f "${COMPOSE_FILE}" up -d --no-deps api worker

IMAGE_TAG="${TARGET_TAG}" "${SCRIPT_DIR}/healthcheck.sh" "${DEPLOY_DIR}" full "${ACTIVE_ENV_FILE}"

printf '%s\n' "${TARGET_TAG}" > "${STATE_FILE}"
chmod 600 "${STATE_FILE}"

echo "SUCCESS: Rolled back to immutable tag '${TARGET_TAG}' and verified health."
