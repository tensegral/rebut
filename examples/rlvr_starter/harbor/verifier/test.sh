#!/usr/bin/env bash
# Drop-in Harbor RLVR verifier entrypoint invoking `rebut audit-rlvr --format harbor`.
# Guarantees an atomic fail-closed `/logs/verifier/reward.json` (`reward: 0.0`) on any error.

set -euo pipefail

TASK_DIR="${TASK_DIR:-/workspace}"
TEST_FILE="${TEST_FILE:-tests/test_discount.py}"
TARGET_FILE="${TARGET_FILE:-src/discount.py}"
GOLD_PATCH="${GOLD_PATCH:-/verifier/gold.diff}"
VERIFIER_LOGS_DIR="${VERIFIER_LOGS_DIR:-/logs/verifier}"
MIN_MUTATION_KILL="${MIN_MUTATION_KILL:-0.75}"

REWARD_PATH="${VERIFIER_LOGS_DIR}/reward.json"
RC=2

mkdir -p "${VERIFIER_LOGS_DIR}"
rm -f "${REWARD_PATH}"

ensure_fail_closed_reward() {
  local exit_code="${RC:-2}"
  if [ -s "${REWARD_PATH}" ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1],encoding="utf-8")); assert isinstance(d,dict) and "reward" in d' "${REWARD_PATH}" >/dev/null 2>&1; then
    return 0
  fi
  local tmp_file="${REWARD_PATH}.tmp.$$"
  printf '{"reward":0.0,"certified":false,"error":"rebut_audit_rlvr_failed","exit_code":%s}\n' "${exit_code}" > "${tmp_file}"
  mv -f "${tmp_file}" "${REWARD_PATH}"
}
trap ensure_fail_closed_reward EXIT

# Key-isolation guard: untrusted rollout containers execute pytest under the container UID (root),
# so private signing keys must stay on a trusted offline curation/attestation host.
if [ -n "${REBUT_SIGNING_KEY:-}" ] && [ "$(id -u)" -eq 0 ] && [ "${REBUT_ALLOW_IN_CONTAINER_SIGNING:-0}" != "1" ]; then
  echo "REBUT SECURITY BLOCK: refusing REBUT_SIGNING_KEY inside a root rollout container." >&2
  echo "Sign Ed25519 DSSE receipts on a trusted curation host (or set REBUT_ALLOW_IN_CONTAINER_SIGNING=1 only for trusted offline curation)." >&2
  RC=2
  exit 2
fi

RC=0
rebut audit-rlvr \
  --path "${TASK_DIR}" \
  --test "${TEST_FILE}" \
  --target-file "${TARGET_FILE}" \
  --gold-patch "${GOLD_PATCH}" \
  --min-mutation-kill "${MIN_MUTATION_KILL}" \
  --format harbor \
  --out "${REWARD_PATH}" || RC=$?

exit "${RC}"
