#!/usr/bin/env python3
"""
PR Comment & Job Summary Waiver-Hint Renderer for Rebut PR Gate.

Appends a collapsible `Need a Maker-Checker Waiver?` block containing copy-pasteable
`/rebut-waive <RULE> path=<PATH> reason="..."` lines ONLY for waivable `error` findings
(strict 1-to-1 parity with `src/engines/pr_gate/waiver_rules.rs::is_unwaivable_security_rule`),
sanitizing paths and reserving byte budget so the 55,000-byte GitHub comment limit never
slices `<details>` or code-fence tags.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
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

RULE_SYNTAX_RE = re.compile(r"^[A-Za-z0-9_-]+$")
BACKTICK_RUN_RE = re.compile(r"`+")


def is_forbidden_control_or_invisible(ch: str) -> bool:
    cp = ord(ch)
    return (
        cp < 0x20
        or cp == 0x7F
        or 0x0080 <= cp <= 0x009F
        or cp == 0x00AD
        or 0x0300 <= cp <= 0x036F
        or cp == 0x061C
        or cp in (0x115F, 0x1160, 0x180E)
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
    Validate & normalize a finding path for a copy-pasteable `/rebut-waive` suggestion.
    Mirrors `waiver_rules.rs::validate_and_normalize_waiver_path` and additionally rejects
    quotes, HTML closing tags, and control/BiDi characters so hints cannot inject arguments.
    """
    if not raw or any(is_forbidden_control_or_invisible(ch) for ch in raw):
        return None
    trimmed = raw.strip()
    if (
        not trimmed
        or trimmed == "."
        or trimmed.startswith("/")
        or trimmed.startswith("\\")
        or ":" in trimmed
        or '"' in trimmed
        or "'" in trimmed
        or "</details>" in trimmed.lower()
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
    all_wild = all(all(c in "*?" for c in seg) for seg in raw_segs)
    has_globstar = any("**" in seg for seg in raw_segs)
    first_wild = ("*" in raw_segs[0]) or ("?" in raw_segs[0])
    if all_wild or (has_globstar and first_wild) or (len(raw_segs) == 1 and first_wild):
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
    has_unwaivable = False

    for f in findings:
        if not isinstance(f, dict) or str(f.get("severity") or "").lower() != "error":
            continue
        code = str(f.get("code") or "").strip().upper()
        if is_unwaivable_rule(code) or not RULE_SYNTAX_RE.match(code):
            has_unwaivable = True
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
    directive_lines = [
        f'/rebut-waive {code} path={_format_path_arg(path)} reason="<explain why this exception is safe (>=12 chars)>"'
        for code, path in shown
    ]
    directives_text = "\n".join(directive_lines)
    fence = _choose_fence(directives_text)

    parts = [
        "\n\n<details>\n<summary>Need a Maker–Checker Waiver?</summary>\n\n",
        "If a blocking finding above is an intentional, reviewed exception (e.g., removing tests for a removed feature), "
        "a **distinct authorized reviewer** (`OWNER`, or a login listed in `waiver-approvers`) can **Approve** this PR "
        "on the current commit and paste the relevant line(s) below into the review body:\n\n",
        f"{fence}text\n{directives_text}\n{fence}\n",
    ]
    if omitted > 0:
        parts.append(
            f"\n_({omitted} additional waivable error(s) omitted; inspect the JSON report for exact paths.)_\n"
        )
    if has_unwaivable:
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
    if hint_bytes > MAX_HINT_BLOCK_BYTES or max_bytes <= hint_bytes + notice_bytes + 128:
        return report_md

    budget = max_bytes - hint_bytes - notice_bytes
    trimmed = _truncate_utf8_on_line_boundary(report_md, budget)
    return trimmed + TRUNC_NOTICE + hint_block


def _write_atomic(dest: Path, text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
    tmp.write_bytes(text.encode("utf-8"))
    os.replace(tmp, dest)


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
