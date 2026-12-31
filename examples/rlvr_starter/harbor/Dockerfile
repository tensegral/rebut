# Harbor RLVR Verifier Image with Rebut (fail-closed SHA-256 verification).
# Build from `examples/rlvr_starter`:
#   docker build -f examples/rlvr_starter/harbor/Dockerfile examples/rlvr_starter
# Optional strict supply-chain digest pin:
#   docker build --build-arg REBUT_SHA256=<64-hex> -f examples/rlvr_starter/harbor/Dockerfile examples/rlvr_starter
#
# SECURITY NOTE FOR PRODUCTION RLVR ROLLOUTS:
# This self-contained starter bakes `sample_task/gold.diff` into `/verifier/gold.diff` for
# offline task-curation demos. In production RLVR agent rollouts, NEVER bake `gold.diff` into
# the agent container image — mount `/verifier/gold.diff` read-only strictly at post-rollout
# verification time under a separate root/verifier trust boundary.

FROM python:3.11-slim-trixie

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ARG REBUT_VERSION=1.0.1
ARG REBUT_SHA256=""
ARG TARGETARCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*' \
    && pip install --no-cache-dir "pytest==8.3.5"

# Download static musl binary on amd64 (immune to glibc mismatches) or aarch64 binary on arm64.
RUN ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$ARCH" in \
      amd64|x86_64) ASSET="rebut-linux-x86_64-musl" ;; \
      arm64|aarch64) ASSET="rebut-linux-aarch64" ;; \
      *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;; \
    esac; \
    VER="${REBUT_VERSION#v}"; \
    if ! printf '%s' "$VER" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then \
      echo "Invalid REBUT_VERSION: ${REBUT_VERSION}" >&2; exit 1; \
    fi; \
    BASE_URL="https://github.com/tensegral/rebut/releases/download/v${VER}"; \
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 \
      -o /tmp/SHA256SUMS.txt "${BASE_URL}/SHA256SUMS.txt"; \
    EXPECTED_SHA="$(awk -v asset="$ASSET" ' \
      { \
        sub(/\r$/, ""); \
        fname = $2; \
        sub(/^\*/, "", fname); \
        if (fname == asset) { \
          h = tolower($1); \
          sub(/^\\/, "", h); \
          print h; \
          exit; \
        } \
      }' /tmp/SHA256SUMS.txt)"; \
    if [ -z "$EXPECTED_SHA" ] || ! printf '%s' "$EXPECTED_SHA" | grep -Eq '^[0-9a-f]{64}$'; then \
      echo "Missing valid 64-hex checksum for ${ASSET}" >&2; exit 1; \
    fi; \
    if [ -n "$REBUT_SHA256" ]; then \
      PINNED_SHA="$(printf '%s' "$REBUT_SHA256" | tr '[:upper:]' '[:lower:]')"; \
      if ! printf '%s' "$PINNED_SHA" | grep -Eq '^[0-9a-f]{64}$' || [ "$EXPECTED_SHA" != "$PINNED_SHA" ]; then \
        echo "Pinned REBUT_SHA256 mismatch: expected ${PINNED_SHA}, release manifest has ${EXPECTED_SHA}" >&2; exit 1; \
      fi; \
    fi; \
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 --retry 3 --retry-delay 2 \
      -o "/tmp/${ASSET}" "${BASE_URL}/${ASSET}"; \
    printf '%s  /tmp/%s\n' "$EXPECTED_SHA" "$ASSET" | sha256sum -c -; \
    install -m 0755 "/tmp/${ASSET}" /usr/local/bin/rebut; \
    rm -f "/tmp/${ASSET}" /tmp/SHA256SUMS.txt; \
    rebut --version

# Stage task workspace strictly WITHOUT gold.diff or bytecode caches.
WORKDIR /workspace
COPY sample_task/workspace/ /workspace/
RUN find /workspace \( -name '__pycache__' -o -name '.pytest_cache' \) -prune -exec rm -rf {} + \
    && find /workspace \( -name '*.pyc' -o -name '*.pyo' \) -delete \
    && find /workspace -name '*.py' -exec sed -i 's/\r$//' {} + \
    && git init -q \
    && git config core.autocrlf false \
    && git config commit.gpgsign false \
    && git config user.name "RLVR Task Builder" \
    && git config user.email "rlvr@tensegral.dev" \
    && git add -A \
    && git commit -q -m "chore: initial RLVR task workspace"

COPY sample_task/gold.diff /verifier/gold.diff
COPY harbor/verifier/test.sh /verifier/test.sh
RUN sed -i 's/\r$//' /verifier/gold.diff /verifier/test.sh && chmod 0755 /verifier/test.sh

ENTRYPOINT ["/verifier/test.sh"]
