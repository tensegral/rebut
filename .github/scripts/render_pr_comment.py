#!/usr/bin/env python3
"""
PR Comment & Job Summary Waiver-Hint Renderer for Rebut PR Gate.

Appends a collapsible `Need a Maker-Checker Waiver?` block containing copy-pasteable
`/rebut-waive <RULE> path=<PATH> reason="<reason>"` lines ONLY for waivable `error` findings
(strict 1-to-1 parity with `src/engines/pr_gate/waiver_rules.rs::is_unwaivable_security_rule`).
Rejects wildcard characters (`*`, `?`) and HTML/control/BiDi characters in suggested paths so
a concrete file finding can never escalate into a recursive glob waiver, keeps `<reason>`
strictly under 12 chars so blind copy-paste cannot pass `waivers.rs` unedited, and closes any
open fences/`<details>` when truncating within GitHub's 55,000-byte cap.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

MAX_HINTS = 10
DEFAULT_MAX_BYTES = 55_000
MAX_HINT_BLOCK_BYTES = 8_000
TRUNC_NOTICE = (
    "\n\n> _Findings output truncated to fit the GitHub comment limit while keeping "
    "the Maker-Checker waiver instructions intact. See the JSON report for all findings._\n"
)

# Must stay in strict 1-to-1 parity with `src/engines/pr_gate/waiver_rules.rs::is_unwaivable_security_rule`
# (verified automatically by `tests/action_auto_waiver_test.py`).
UNWAIVABLE_PREFIXES: tuple[str, ...] = (
    "ROLE_FIREWALL_",
    "WAIVER_",
    "RLVR_",
    "POLICY_",
)

UNWAIVABLE_EXACT_CODES: frozenset[str] = frozenset(
    {
        "UNTRUSTED_REBUT_CONFIG_MODIFIED",
        "UNTRUSTED_CUSTOM_RUNNER_BLOCKED",
        "INVALID_REBUT_TOML",
        "INVALID_WAIVER_FILE",
        "RUNNER_CONFIG_TAMPER",
        "TEST_SWALLOWED_ASSERTION",
        "TEST_TAUTOLOGY_ASSERTION",
        "TEST_DEAD_ASSERTION",
        "TEST_DUPLICATE_DEFINITION",
        "TEST_ONLY_FOCUS_LOCK",
        "MUTATION_INFRA_ERROR",
        "MUTATION_LOCK_FAILED",
        "SANDBOX_ERROR",
        "PROTECTED_GOVERNANCE_PATH",
        "PATH_TRAVERSAL_BLOCKED",
        "WAIVED_FINDING",
    }
)

RULE_SYNTAX_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
BACKTICK_RUN_RE = re.compile(r"`+")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def is_forbidden_control_or_invisible(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp < 0x20
        or cp == 0x7F
        or 0x0080 <= cp <= 0x009F
        or cp == 0x00AD
        or 0x0300 <= cp <= 0x036F
        or cp == 0x061C
        or cp in (0x115F, 0x1160, 0x180E, 0x2028, 0x2029)
        or 0x200B <= cp <= 0x200F
        or 0x202A <= cp <= 0x202E
        or 0x2060 <= cp <= 0x206F
        or cp in (0x2800, 0x3164)
        or 0xFE00 <= cp <= 0xFE0F
        or cp in (0xFEFF, 0xFFA0)
        or 0xE0000 <= cp <= 0xE007F
    )


def is_unwaivable_rule(code: str) -> bool:
    up = (code or "").strip().upper()
    if not up:
        return True
    if any(up.startswith(pfx) for pfx in UNWAIVABLE_PREFIXES):
        return True
    return up in UNWAIVABLE_EXACT_CODES


def normalize_safe_hint_path(raw: str) -> str | None:
    """
    Validate & normalize a concrete finding path for a copy-pasteable `/rebut-waive` hint.
    Unconditionally rejects glob metacharacters (`*`, `?`), HTML angle brackets (`<`, `>`),
    quotes, traversal (`..`), and control/BiDi/line-separator characters.
    """
    if not raw or any(is_forbidden_control_or_invisible(ch) for ch in raw):
        return None
    trimmed = raw.strip()
    if (
        not trimmed
        or trimmed == "."
        or trimmed.startswith("/")
        or trimmed.startswith("\\")
        or any(ch in trimmed for ch in (":", '"', "'", "*", "?", "<", ">"))
    ):
        return None

    unified = trimmed.replace("\\", "/")
    raw_segs: list[str] = []
    saw_non_dot = False
    for seg in unified.split("/"):
        if not seg:
            continue
        if seg == "..":
            return None
        if seg == ".":
            if saw_non_dot:
                return None
            continue
        saw_non_dot = True
        raw_segs.append(seg)

    if not raw_segs:
        return None
    return "/".join(raw_segs)


def _format_path_arg(norm_path: str) -> str:
    if any(ch.isspace() for ch in norm_path):
        return f'"{norm_path}"'
    return norm_path


def _choose_fence(content: str) -> str:
    longest = 0
    for m in BACKTICK_RUN_RE.finditer(content):
        longest = max(longest, len(m.group(0)))
    return "`" * max(3, longest + 1)


def _close_open_markdown_blocks(text: str) -> str:
    """Close any open CommonMark code fence or `<details>` tag left open by byte truncation."""
    fence_char = ""
    fence_len = 0
    open_details = 0
    for raw_line in text.splitlines():
        if fence_char:
            stripped = raw_line.lstrip(" ")
            indent = len(raw_line) - len(stripped)
            if indent <= 3:
                rest = stripped.lstrip(fence_char)
                if len(stripped) - len(rest) >= fence_len and rest.strip() == "":
                    fence_char = ""
                    fence_len = 0
            continue
        m_open = FENCE_OPEN_RE.match(raw_line)
        if m_open:
            marker = m_open.group(1)
            if marker[0] == "~" or "`" not in m_open.group(2):
                fence_char = marker[0]
                fence_len = len(marker)
                continue
        low = raw_line.lower()
        open_details += low.count("<details")
        open_details = max(0, open_details - low.count("</details>"))

    suffix = ""
    if fence_char:
        suffix += "\n" + (fence_char * fence_len) + "\n"
    if open_details > 0:
        suffix += "\n</details>" * open_details + "\n"
    return suffix


def _truncate_utf8_on_line_boundary(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = raw[:max_bytes]
    while cut:
        try:
            decoded = cut.decode("utf-8")
            break
        except UnicodeDecodeError:
            cut = cut[:-1]
    else:
        return ""
    nl = decoded.rfind("\n")
    if nl > 0:
        return decoded[:nl]
    return decoded


def render_enriched_markdown(
    report_md: str,
    report_json: dict[str, Any],
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> str:
    """Append collapsible Maker-Checker waiver hints for waivable error findings."""
    verdict = str(report_json.get("verdict") or "").lower()
    exit_code = report_json.get("exit_code")
    if verdict != "fail" and exit_code != 1:
        return report_md

    findings = report_json.get("findings")
    if not isinstance(findings, list):
        return report_md

    hint_pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    has_unwaivable_code = False
    has_waiver_error = False

    for f in findings:
        if not isinstance(f, dict) or str(f.get("severity") or "").lower() != "error":
            continue
        code = str(f.get("code") or "").strip().upper()
        if is_unwaivable_rule(code) or not RULE_SYNTAX_RE.match(code):
            if code.startswith("WAIVER_") or code == "INVALID_WAIVER_FILE":
                has_waiver_error = True
            else:
                has_unwaivable_code = True
            continue
        safe_path = normalize_safe_hint_path(str(f.get("file") or ""))
        if not safe_path:
            continue
        key = (code, safe_path)
        if key not in seen:
            seen.add(key)
            hint_pairs.append(key)

    if not hint_pairs:
        return report_md

    shown = hint_pairs[:MAX_HINTS]
    omitted = len(hint_pairs) - len(shown)
    # Placeholder `<reason>` is intentionally < 12 chars so blind unedited copy-paste fails closed!
    directive_lines = [
        f'/rebut-waive {code} path={_format_path_arg(path)} reason="<reason>"'
        for code, path in shown
    ]
    directives_text = "\n".join(directive_lines)
    fence = _choose_fence(directives_text)

    parts = [
        "\n\n<details>\n<summary>Need a Maker–Checker Waiver?</summary>\n\n",
        "If a blocking finding above is an intentional, reviewed exception (e.g., removing tests for a removed feature), "
        "a **distinct authorized reviewer** (`OWNER` on personal repos, or a login listed in `waiver-approvers` — required for "
        "organization repos) can submit a **fresh, unedited Approve** review on the current commit containing the line(s) below "
        "(replace `<reason>` with `>= 12` chars explaining why this exception is safe):\n\n",
        f"{fence}text\n{directives_text}\n{fence}\n",
    ]
    if omitted > 0:
        parts.append(
            f"\n_({omitted} additional waivable error(s) omitted; inspect the JSON report for exact paths.)_\n"
        )
    if has_waiver_error:
        parts.append(
            "\n> **Note:** An existing `/rebut-waive` directive on this PR failed validation (see `WAIVER_*` error above); "
            "submit a fresh unedited Approve review with a corrected directive.\n"
        )
    if has_unwaivable_code:
        parts.append(
            "\n> **Note:** Unwaivable security/integrity errors are also present on this PR; "
            "those cannot be waived and must be fixed in code.\n"
        )
    parts.append("\n</details>\n")
    hint_block = "".join(parts)

    hint_bytes = len(hint_block.encode("utf-8"))
    md_bytes = len(report_md.encode("utf-8"))
    if md_bytes + hint_bytes <= max_bytes:
        return report_md + hint_block

    notice_bytes = len(TRUNC_NOTICE.encode("utf-8"))
    if hint_bytes > MAX_HINT_BLOCK_BYTES or max_bytes <= hint_bytes + notice_bytes + 160:
        if md_bytes <= max_bytes:
            return report_md
        trimmed = _truncate_utf8_on_line_boundary(report_md, max(0, max_bytes - notice_bytes - 32))
        closers = _close_open_markdown_blocks(trimmed)
        return trimmed + closers + TRUNC_NOTICE

    # Reserve extra 64 bytes for any closing fence/`</details>` needed on the truncated prefix.
    budget = max(0, max_bytes - hint_bytes - notice_bytes - 64)
    trimmed = _truncate_utf8_on_line_boundary(report_md, budget)
    closers = _close_open_markdown_blocks(trimmed)
    combined = trimmed + closers + TRUNC_NOTICE + hint_block
    if len(combined.encode("utf-8")) <= max_bytes:
        return combined
    # Fallback tightening if nested tags took > 64 bytes
    tighter = _truncate_utf8_on_line_boundary(report_md, max(0, budget - len(closers.encode("utf-8"))))
    closers2 = _close_open_markdown_blocks(tighter)
    return tighter + closers2 + TRUNC_NOTICE + hint_block


def _write_atomic(dest: Path, text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8"))
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Enrich Rebut PR Gate Markdown with waivable hints.")
    parser.add_argument("--report-md", required=True)
    parser.add_argument("--report-json", required=True)
    parser.add_argument("--out-md", required=True)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    args = parser.parse_args()

    md_text = Path(args.report_md).read_text(encoding="utf-8")
    report_json = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
    enriched = render_enriched_markdown(md_text, report_json, max_bytes=args.max_bytes)
    _write_atomic(Path(args.out_md), enriched)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
