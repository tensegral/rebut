#!/usr/bin/env python3
"""Reference Open JSON Runner Protocol v1 adapter for Rebut (Python / pytest).

Reads one Protocol v1 JSON request from stdin, executes `pytest -q` inside the
isolated `workspace_dir` provided by Rebut, and writes one Protocol v1 JSON
response to stdout without polluting stdout with test-runner logs.

Example `rebut.toml` configuration (requires `--trust-repo-config` or
`REBUT_TRUST_REPO_CONFIG=1`, and `rebut.toml` + adapter script unmodified in PR;
use `"python"` on Windows if `python3` is not on PATH):

    [runners.protocol.py_ref]
    extensions = [".py"]
    command = ["python3", "examples/protocol_adapter_python.py"]
    timeout_secs = 120

To adapt this template for Java (Maven/Gradle), C# (dotnet), C/C++ (ctest), or
any custom toolchain, replace `build_runner_command()`, `parse_pytest_counts()`,
and `looks_like_compile_or_collection_error()`.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "1"
MAX_STDIN_BYTES = 1_048_576
MAX_FAILURE_EXCERPT_CHARS = 2048

# Matches pytest's final summary line counts only (anchored to lines ending in `in <secs>s`).
_PYTEST_SUMMARY_LINE_RE = re.compile(r"\bin\s+\d+(?:\.\d+)?s\b")
_PYTEST_COUNT_RE = re.compile(
    r"\b(\d+)\s+(passed|failed|xfailed|xpassed|error|errors)\b"
)
_COMPILE_ERROR_MARKERS = (
    "SyntaxError:",
    "IndentationError:",
    "TabError:",
    "ImportError:",
    "ModuleNotFoundError:",
    "ERROR collecting ",
)


def clamp_excerpt(text: str) -> str:
    cleaned = text.strip()
    if len(cleaned) <= MAX_FAILURE_EXCERPT_CHARS:
        return cleaned
    return cleaned[:MAX_FAILURE_EXCERPT_CHARS] + "..."


def decode_output(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return raw


def emit_response(
    status: str,
    tests_executed: int,
    duration_ms: int,
    failure_excerpt: str | None = None,
) -> int:
    payload: dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "status": status,
        "tests_executed": max(0, int(tests_executed)),
        "duration_ms": max(0, int(duration_ms)),
    }
    if failure_excerpt:
        payload["failure_excerpt"] = clamp_excerpt(failure_excerpt)
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()
    return 0


def is_safe_relative_test_path(workspace: Path, rel_path: str) -> bool:
    if (
        not rel_path
        or rel_path.startswith(("-", "/", "\\"))
        or ":" in rel_path
        or "\x00" in rel_path
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_path)
    ):
        return False
    p = Path(rel_path)
    if p.is_absolute() or ".." in p.parts:
        return False
    try:
        ws_real = workspace.resolve(strict=True)
        target_real = (workspace / p).resolve(strict=True)
    except OSError:
        return False
    try:
        target_real.relative_to(ws_real)
    except ValueError:
        return False
    return target_real.is_file()


def build_runner_command(test_file: str) -> list[str]:
    """Swap this function to adapt the template to mvn/gradle/dotnet/ctest."""
    return [
        sys.executable,
        "-B",
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "--tb=short",
        "--no-header",
        "--",
        test_file,
    ]


def parse_pytest_counts(combined_output: str) -> tuple[int, int, int]:
    """Returns `(executed_tests, passed_count, error_count)` from pytest's final summary line."""
    lines = [ln.strip() for ln in combined_output.splitlines() if ln.strip()]
    summary_line = ""
    for ln in reversed(lines):
        if _PYTEST_SUMMARY_LINE_RE.search(ln) and _PYTEST_COUNT_RE.search(ln):
            summary_line = ln
            break
    if not summary_line:
        return 0, 0, 0

    passed = 0
    failed = 0
    xfailed = 0
    xpassed = 0
    errors = 0
    for count_str, kind in _PYTEST_COUNT_RE.findall(summary_line):
        n = int(count_str)
        if kind == "passed":
            passed += n
        elif kind == "failed":
            failed += n
        elif kind == "xfailed":
            xfailed += n
        elif kind == "xpassed":
            xpassed += n
        elif kind in ("error", "errors"):
            errors += n
    executed = passed + failed + xfailed + xpassed
    return executed, passed, errors


def looks_like_compile_or_collection_error(combined_output: str) -> bool:
    return any(marker in combined_output for marker in _COMPILE_ERROR_MARKERS)


def is_abnormal_crash_exit(returncode: int) -> bool:
    if returncode < 0:
        return True
    # Windows unhandled exception / NTSTATUS codes (0xC0000000..0xFFFFFFFF).
    if os.name == "nt" and returncode >= 0x80000000:
        return True
    return False


def main() -> int:
    t0 = time.monotonic()

    def elapsed_ms() -> int:
        return max(1, int((time.monotonic() - t0) * 1000))

    raw_stdin = sys.stdin.read(MAX_STDIN_BYTES + 1)
    if len(raw_stdin.encode("utf-8", errors="ignore")) > MAX_STDIN_BYTES:
        return emit_response(
            "infra_error", 0, elapsed_ms(), f"Request JSON exceeded {MAX_STDIN_BYTES} byte limit."
        )

    try:
        req = json.loads(raw_stdin)
    except Exception as exc:
        return emit_response("infra_error", 0, elapsed_ms(), f"Invalid request JSON: {exc}")

    if not isinstance(req, dict):
        return emit_response("infra_error", 0, elapsed_ms(), "Request payload must be a JSON object.")

    proto_ver = req.get("protocol_version")
    if not isinstance(proto_ver, str) or proto_ver != PROTOCOL_VERSION:
        return emit_response(
            "infra_error",
            0,
            elapsed_ms(),
            f"Unsupported protocol_version: {proto_ver!r}",
        )

    workspace_raw = req.get("workspace_dir")
    test_file = req.get("test_file")
    timeout_ms_raw = req.get("timeout_ms", 120_000)

    if not isinstance(workspace_raw, str) or not isinstance(test_file, str):
        return emit_response(
            "infra_error", 0, elapsed_ms(), "workspace_dir and test_file must be strings."
        )
    workspace_raw = workspace_raw.strip()
    test_file = test_file.strip()

    if isinstance(timeout_ms_raw, bool) or not isinstance(timeout_ms_raw, int) or timeout_ms_raw <= 0:
        return emit_response("infra_error", 0, elapsed_ms(), "timeout_ms must be a positive integer.")

    if not workspace_raw or not test_file:
        return emit_response(
            "infra_error", 0, elapsed_ms(), "Missing required workspace_dir or test_file."
        )

    workspace = Path(workspace_raw)
    if not workspace.is_dir():
        return emit_response(
            "infra_error", 0, elapsed_ms(), f"workspace_dir does not exist: {workspace_raw}"
        )

    if not is_safe_relative_test_path(workspace, test_file):
        return emit_response(
            "infra_error",
            0,
            elapsed_ms(),
            f"Unsafe or missing workspace-relative test_file: {test_file}",
        )

    # Leave a small margin inside Rebut's outer hard kill timeout, accounting for startup latency.
    remaining_secs = (timeout_ms_raw / 1000.0) - (time.monotonic() - t0)
    margin_secs = min(0.5, (timeout_ms_raw / 1000.0) * 0.2)
    timeout_secs = max(0.2, remaining_secs - margin_secs)

    cmd = build_runner_command(test_file)

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.setdefault("PYTHONIOENCODING", "utf-8")
    # Ensure isolated workspace imports resolve before site-packages (Rebut scrubs PYTHONPATH).
    ws_paths = [str(workspace.resolve())]
    src_dir = workspace / "src"
    if src_dir.is_dir():
        ws_paths.append(str(src_dir.resolve()))
    existing_pp = env.get("PYTHONPATH", "")
    if existing_pp:
        ws_paths.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(ws_paths)

    popen_kwargs: dict[str, Any] = {
        "cwd": str(workspace),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
    }
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        return emit_response("infra_error", 0, elapsed_ms(), f"Failed to spawn pytest: {exc}")

    try:
        stdout_b, stderr_b = proc.communicate(timeout=timeout_secs)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
        else:
            proc.kill()
        try:
            stdout_b, stderr_b = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            stdout_b, stderr_b = b"", b""
        partial = "\n".join(
            part for part in (decode_output(stdout_b), decode_output(stderr_b)) if part.strip()
        ).strip()
        return emit_response(
            "timeout",
            0,
            elapsed_ms(),
            partial or f"Test command timed out after {timeout_secs:.1f}s",
        )

    combined = "\n".join(
        part for part in (decode_output(stdout_b), decode_output(stderr_b)) if part.strip()
    ).strip()

    # Never credit signal or NTSTATUS crashes as killed mutants (fail closed -> infra_error).
    if is_abnormal_crash_exit(proc.returncode):
        return emit_response(
            "infra_error",
            0,
            elapsed_ms(),
            combined or f"pytest crashed abnormally (exit {proc.returncode}).",
        )

    executed, _passed, errors = parse_pytest_counts(combined)

    if proc.returncode == 0:
        if executed <= 0:
            return emit_response(
                "infra_error",
                0,
                elapsed_ms(),
                combined or "pytest exited 0 but reported 0 executed tests.",
            )
        return emit_response("passed", executed, elapsed_ms())

    if proc.returncode == 5:
        return emit_response("infra_error", 0, elapsed_ms(), combined or "pytest collected 0 tests.")

    if proc.returncode == 1 and executed > 0:
        return emit_response("failed", executed, elapsed_ms(), combined)

    if looks_like_compile_or_collection_error(combined) or (proc.returncode == 2 and errors > 0):
        # Unviable / uncompilable mutant: never credited as killed; triggers Rebut backfill.
        return emit_response("compile_error", 0, elapsed_ms(), combined)

    if proc.returncode == 1 and errors > 0:
        # Runtime fixture/setup error during test execution (not a collection syntax error).
        return emit_response("failed", errors, elapsed_ms(), combined)

    if executed > 0:
        return emit_response("failed", executed, elapsed_ms(), combined)

    return emit_response(
        "infra_error",
        0,
        elapsed_ms(),
        combined or f"pytest exited with unexpected code {proc.returncode} and 0 executed tests.",
    )


if __name__ == "__main__":
    sys.exit(main())
