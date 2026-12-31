#!/usr/bin/env bash
# Drop-in Harbor RLVR verifier entrypoint invoking `rebut audit-rlvr --format harbor`.
# Guarantees an atomic fail-closed `/logs/verifier/reward.json` (`reward: 0.0`) on any error,
# mismatch, symlink tamper, or abnormal termination.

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
  if [ ! -L "${REWARD_PATH}" ] && [ -s "${REWARD_PATH}" ] \
    && python3 -c '
import json, sys
rc = int(sys.argv[2])
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert isinstance(d, dict)
rw = d.get("reward")
assert isinstance(rw, (int, float)) and not isinstance(rw, bool) and isinstance(d.get("certified"), bool)
if rc == 0:
    assert rw == 1.0 and d["certified"] is True
elif rc == 1:
    assert rw == 0.0 and d["certified"] is False
else:
    raise AssertionError("non-0/1 exit must overwrite reward.json fail-closed")
' "${REWARD_PATH}" "${exit_code}" >/dev/null 2>&1; then
    return 0
  fi
  local tmp_file="${REWARD_PATH}.tmp.$$"
  rm -f "${REWARD_PATH}"
  printf '{"reward":0.0,"certified":false,"error":"rebut_audit_rlvr_failed","exit_code":%s}\n' "${exit_code}" > "${tmp_file}"
  mv -f "${tmp_file}" "${REWARD_PATH}"
  if [ "${exit_code}" -eq 0 ]; then
    exit 2
  fi
}
trap ensure_fail_closed_reward EXIT

# Key-isolation guard MUST run before any git config / CLI side effects: untrusted rollout
# containers execute pytest under the same container UID (root OR non-root), so private signing
# keys must NEVER enter rollout containers unless explicitly opted in (`REBUT_ALLOW_IN_CONTAINER_SIGNING=1`).
if [ -n "${REBUT_SIGNING_KEY:-}" ] && [ "${REBUT_ALLOW_IN_CONTAINER_SIGNING:-0}" != "1" ]; then
  echo "REBUT SECURITY BLOCK: refusing REBUT_SIGNING_KEY inside an untrusted rollout container." >&2
  echo "Sign Ed25519 DSSE receipts on a trusted curation host (or set REBUT_ALLOW_IN_CONTAINER_SIGNING=1 only for trusted offline curation)." >&2
  RC=2
  exit 2
fi

if [[ "${TEST_FILE}" == -* ]] || [[ "${TARGET_FILE}" == -* ]]; then
  echo "REBUT ERROR: TEST_FILE and TARGET_FILE must not start with '-'." >&2
  RC=2
  exit 2
fi

git config --global --add safe.directory "${TASK_DIR}" 2>/dev/null || true

RC=0
rebut audit-rlvr \
  --path="${TASK_DIR}" \
  --test="${TEST_FILE}" \
  --target-file="${TARGET_FILE}" \
  --gold-patch="${GOLD_PATCH}" \
  --min-mutation-kill="${MIN_MUTATION_KILL}" \
  --format=harbor \
  --out="${REWARD_PATH}" || RC=$?

exit "${RC}"
