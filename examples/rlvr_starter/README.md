# Rebut 5-Minute RLVR Starter Kit (Harbor · Modal · Daytona)

Drop-in templates for running `rebut audit-rlvr --format harbor` inside isolated RLVR sandboxes to reject git-history leakage, oracle leaks, trivial-stub hackability, and weak evaluation suites — outputting standard Harbor `reward.json` (`1.0` / `0.0`) at `$0` LLM cost.

```text
sample_task/workspace/   (clean 1-commit git repo — NEVER place gold.diff here!)
sample_task/gold.diff    (staged outside workspace at /verifier/gold.diff or /tmp/rebut_verifier/gold.diff)
          │
          ▼
Isolated Container (Harbor / Modal / Daytona) + static rebut-linux-x86_64-musl
          │
          ▼
/logs/verifier/reward.json   (fail-closed reward: 1.0 iff exit 0 & certified; 0.0 on any error/tamper)
```

---

## 1. Verify Locally in 10 Seconds (Zero Cloud Keys Required)

```bash
python examples/rlvr_starter/smoke_test.py
# Optional — also build and run the real Harbor Docker container:
python examples/rlvr_starter/smoke_test.py --docker
```

`smoke_test.py` validates:
1. **Clean certified task** (`reward: 1.0`, `6/6` Harbor checks `true`) + offline trusted Ed25519 DSSE signing (`rebut keygen` + `--receipt-out`) & verification (`rebut verify-receipt --expect-verdict certified --require-mutation`).
2. **Poisoned task A** (2-commit git history leak) → `reward: 0.0` (`git_hygiene: false`).
3. **Poisoned task B** (`assert True` tautology test) → `reward: 0.0` (`test_integrity: false`).
4. **Poisoned task C** (`gold.diff` leaked inside workspace) → `reward: 0.0` (`RLVR_ORACLE_FILE_LEAK`).
5. **Template & fail-closed hardening** (shell-injection guards, `bash -n` on Modal/Daytona/Harbor scripts, forged-reward overwrite on non-zero exit, and `REBUT_SIGNING_KEY` refusal).

---

## 2. Harbor Container Verifier (`harbor/`)

Build from `examples/rlvr_starter/` and run:

```bash
docker build -f examples/rlvr_starter/harbor/Dockerfile -t rebut-rlvr-starter examples/rlvr_starter
mkdir -p /tmp/harbor-logs
docker run --rm -v /tmp/harbor-logs:/logs/verifier rebut-rlvr-starter
cat /tmp/harbor-logs/reward.json
```

- Uses `SHELL ["/bin/bash", "-euo", "pipefail", "-c"]`, static **`rebut-linux-x86_64-musl`** on `amd64` (immune to Debian Bookworm `glibc 2.36` vs Ubuntu `2.39` mismatches), and `rebut-linux-aarch64` on `arm64` (`python:3.11-slim-trixie`).
- `harbor/verifier/test.sh` guarantees fail-closed `reward.json` (`reward: 0.0`) via an `EXIT` trap enforcing strict `(exit_code, reward, certified)` parity and rejecting symlink tampering.

## 3. Modal (`modal/modal_eval.py`, `modal>=1.0`)

```bash
pip install "modal>=1.0"
modal setup
modal run examples/rlvr_starter/modal/modal_eval.py
```

## 4. Daytona (`daytona/daytona_eval.py`, `daytona>=0.20`)

```bash
pip install "daytona>=0.20"
export DAYTONA_API_KEY="your-key"
python examples/rlvr_starter/daytona/daytona_eval.py
```

---

## Security & Supply-Chain Notes

- **Never put `gold.diff` inside `TASK_DIR` (or inside agent rollout images):** `rebut audit-rlvr` rejects any `gold.*` file inside the workspace (`RLVR_ORACLE_FILE_LEAK`). The self-contained `harbor/Dockerfile` bakes `sample_task/gold.diff` into `/verifier/gold.diff` strictly for offline task-curation demos — in production RLVR agent rollouts, mount `/verifier/gold.diff` read-only strictly at post-rollout verification time.
- **Keep `REBUT_SIGNING_KEY` outside untrusted rollout containers (root OR non-root):** `rebut audit-rlvr` executes `pytest` under the same container UID, so `harbor/verifier/test.sh` refuses `REBUT_SIGNING_KEY` unconditionally unless `REBUT_ALLOW_IN_CONTAINER_SIGNING=1` is opted into for trusted offline curation. Emit signed Ed25519 DSSE receipts strictly on a trusted offline curation/attestation host, then verify offline anywhere via `rebut verify-receipt`.
- **Transfer integrity vs. zero-trust digest pinning:** Downloading `SHA256SUMS.txt` alongside the binary verifies transfer integrity against the release manifest. For zero-trust supply-chain pinning, pass `--build-arg REBUT_SHA256=<64-hex>` (or `REBUT_SHA256=<64-hex>` env var in Modal/Daytona).
