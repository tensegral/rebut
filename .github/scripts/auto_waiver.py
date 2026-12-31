#!/usr/bin/env python3
"""
Automated GitHub Maker-Checker Waiver Synthesizer for Rebut PR Gate.

Fetches live PR state and paginated PR reviews via GITHUB_TOKEN, enforces 5 fail-closed
authorization gates (OWNER-only default or explicit `waiver-approvers` allowlist, latest
state-changing review == APPROVED, exact commit_id == PR_HEAD_SHA, User != PR author),
parses explicit top-level `/rebut-waive <RULE> path=<PATH> reason="..."` directives
(ignoring fenced code blocks, indented code, blockquotes, and HTML comments), and emits
`$RUNNER_TEMP/rebut-auto-waivers.json` (schema_version "1.0") for `rebut pr-gate --waiver-file`.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

MAX_PAGES = 10
MAX_DIRECTIVES = 50
MAX_WAIVER_JSON_BYTES = 65_536
API_TIMEOUT_SECS = 15

LOGIN_RE = re.compile(r"^(?!.*--)[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PR_NUM_RE = re.compile(r"^[1-9][0-9]*$")
NEXT_LINK_RE = re.compile(r'<[^>]+>\s*;\s*rel="next"')
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
BLOCKQUOTE_RE = re.compile(r"^ {0,3}>")
DIRECTIVE_PREFIX_RE = re.compile(r"^ {0,3}/rebut-waive(?:[ \t]+(.*)|[ \t]*)$")


class AutoWaiverError(RuntimeError):
    """Fail-closed configuration, API, freshness, or safety-cap error (exit 2)."""


def parse_allowlist(raw: str) -> set[str] | None:
    """Parse optional comma-separated `waiver-approvers` allowlist (None => OWNER-only default)."""
    if raw == "":
        return None
    if raw.strip() == "":
        raise AutoWaiverError("Invalid whitespace-only `waiver-approvers` input (fail-closed).")
    allowed: set[str] = set()
    for part in raw.split(","):
        tok = part.strip()
        if tok.startswith("@"):
            tok = tok[1:]
        if not tok or not LOGIN_RE.match(tok):
            raise AutoWaiverError(
                f"Invalid GitHub login {part!r} in `waiver-approvers` (fail-closed)."
            )
        allowed.add(tok.lower())
    if not allowed:
        raise AutoWaiverError("`waiver-approvers` resolved to an empty list (fail-closed).")
    return allowed


def validate_api_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip("/")
    if url.startswith("https://") or url.startswith("http://127.0.0.1") or url.startswith("http://localhost"):
        return url
    raise AutoWaiverError(f"Refusing non-HTTPS GitHub API URL: {raw_url!r}")


def has_next_link(link_header: str) -> bool:
    return bool(NEXT_LINK_RE.search(link_header or ""))


def _github_get_json(url: str, token: str) -> tuple[Any, str]:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "rebut-pr-gate-auto-waiver",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=API_TIMEOUT_SECS) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            link_hdr = resp.headers.get("Link", "")
            if status != 200:
                raise AutoWaiverError(f"GitHub API returned HTTP {status} for {url}")
            return json.loads(body), link_hdr
    except urllib.error.HTTPError as exc:
        raise AutoWaiverError(
            f"GitHub API HTTP {exc.code} while fetching {url} (ensure `pull-requests: read` and valid github-token)."
        ) from exc
    except urllib.error.URLError as exc:
        raise AutoWaiverError(f"GitHub API network error while fetching {url}: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise AutoWaiverError(f"Malformed JSON response from GitHub API {url}: {exc}") from exc


def fetch_pr_and_reviews(
    api_url: str,
    repo: str,
    pr_number: str,
    token: str,
    expected_head_sha: str,
) -> list[dict[str, Any]]:
    """Fetch live PR metadata (TOCTOU freshness guard) and paginated PR reviews."""
    base = validate_api_url(api_url)
    pr_url = f"{base}/repos/{repo}/pulls/{pr_number}"
    pr_data, _ = _github_get_json(pr_url, token)
    if not isinstance(pr_data, dict):
        raise AutoWaiverError("GitHub PR endpoint returned non-object payload.")
    pr_state = str(pr_data.get("state") or "").lower()
    if pr_state != "open":
        raise AutoWaiverError(
            f"PR #{pr_number} is no longer open (live state={pr_state!r}); refusing stale auto-waiver synthesis."
        )
    live_sha = str(((pr_data.get("head") or {}).get("sha")) or "").strip()
    if not SHA40_RE.match(live_sha) or live_sha.lower() != expected_head_sha.lower():
        raise AutoWaiverError(
            f"Stale webhook SHA detected for PR #{pr_number}: webhook head={expected_head_sha}, live head={live_sha or '<missing>'} (fail-closed)."
        )

    reviews: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        rev_url = f"{base}/repos/{repo}/pulls/{pr_number}/reviews?per_page=100&page={page}"
        page_data, link_hdr = _github_get_json(rev_url, token)
        if not isinstance(page_data, list):
            raise AutoWaiverError(f"GitHub PR reviews page {page} returned non-list payload.")
        for item in page_data:
            if isinstance(item, dict):
                reviews.append(item)
        if not has_next_link(link_hdr):
            break
        if page == MAX_PAGES:
            raise AutoWaiverError(
                f"PR #{pr_number} exceeds the {MAX_PAGES * 100}-review pagination limit; pass an explicit external `waiver-file` instead (fail-closed)."
            )
    return reviews


def select_active_approved_reviews(
    reviews: list[dict[str, Any]],
    pr_head_sha: str,
    pr_author: str,
    allowlist: set[str] | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """
    Apply GitHub's review state machine + 5-gate Maker-Checker authorization filter:
      1. Keep latest state-changing review per user (`APPROVED`, `CHANGES_REQUESTED`, `DISMISSED`).
      2. Require latest state == `APPROVED`.
      3. Require `commit_id == pr_head_sha` (no stale approvals).
      4. Require `user.type == "User"` and `login != pr_author` (no bots / self-approval).
      5. Require `login in allowlist` (when `waiver-approvers` set) else `author_association == "OWNER"`.
    """
    notices: list[str] = []
    state_changing: list[tuple[str, int, str, dict[str, Any]]] = []
    for rev in reviews:
        if not isinstance(rev, dict):
            continue
        state = str(rev.get("state") or "").upper()
        if state not in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            continue
        user = rev.get("user")
        if not isinstance(user, dict):
            continue
        login = str(user.get("login") or "").strip()
        if not login:
            continue
        submitted_at = str(rev.get("submitted_at") or "")
        try:
            rid = int(rev.get("id") or 0)
        except (TypeError, ValueError):
            rid = 0
        state_changing.append((submitted_at, rid, login.lower(), rev))

    state_changing.sort(key=lambda item: (item[0], item[1]))
    latest_by_user: dict[str, tuple[str, int, dict[str, Any]]] = {}
    for submitted_at, rid, login_low, rev in state_changing:
        latest_by_user[login_low] = (submitted_at, rid, rev)

    ordered_latest = sorted(latest_by_user.values(), key=lambda item: (item[0], item[1]))
    expected_sha_low = pr_head_sha.lower()
    pr_author_low = pr_author.strip().lower()
    active: list[dict[str, Any]] = []

    for _, rid, rev in ordered_latest:
        state = str(rev.get("state") or "").upper()
        user = rev.get("user") or {}
        login = str(user.get("login") or "").strip()
        user_type = str(user.get("type") or "").strip()
        commit_id = str(rev.get("commit_id") or "").strip()
        assoc = str(rev.get("author_association") or "").strip().upper()

        if state != "APPROVED":
            continue
        if commit_id.lower() != expected_sha_low:
            notices.append(
                f"Skipped stale approval review #{rid} by `{login}` (commit_id={commit_id[:10] or '<none>'} != head={pr_head_sha[:10]})."
            )
            continue
        if user_type != "User":
            notices.append(
                f"Skipped non-human approval review #{rid} by `{login}` (type={user_type or '<unknown>'})."
            )
            continue
        if login.lower() == pr_author_low:
            notices.append(
                f"Skipped self-approval review #{rid} by PR author `{login}`."
            )
            continue
        if allowlist is not None:
            if login.lower() not in allowlist:
                notices.append(
                    f"Skipped approval review #{rid} by `{login}` (not listed in `waiver-approvers`)."
                )
                continue
        elif assoc != "OWNER":
            notices.append(
                f"Skipped approval review #{rid} by `{login}` (author_association={assoc or '<none>'}; default requires OWNER or explicit `waiver-approvers`)."
            )
            continue
        active.append(rev)

    return active, notices


def _strip_html_comments_line(line: str, in_comment: bool) -> tuple[str, bool]:
    """Strip HTML comments on a single non-fenced line, tracking multi-line state."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if in_comment:
            end = line.find("-->", i)
            if end == -1:
                return "".join(out), True
            in_comment = False
            i = end + 3
        else:
            start = line.find("<!--", i)
            if start == -1:
                out.append(line[i:])
                break
            out.append(line[i:start])
            in_comment = True
            i = start + 4
    return "".join(out), in_comment


def _parse_directive_args(rest: str) -> tuple[str, str, str]:
    """
    Tokenize `<RULE> path=<PATH> reason="<TEXT>"` (accepting path/reason in either order).
    Malformed directives still return a tuple (with empty invalid fields) so `waivers.rs`
    reports explicit fail-closed `WAIVER_*` diagnostics in the PR comment.
    """
    s = rest.strip()
    if not s:
        return ("", "", "")

    i = 0
    n = len(s)
    while i < n and not s[i].isspace():
        i += 1
    rule = s[:i]
    if "=" in rule:
        return ("", "", "")

    parsed: dict[str, str] = {}
    malformed = False

    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        key_start = i
        while i < n and s[i] not in "= \t":
            i += 1
        key = s[key_start:i].lower()
        if i >= n or s[i] != "=" or key not in {"path", "reason"} or key in parsed:
            malformed = True
            break
        i += 1  # consume '='
        if i >= n:
            parsed[key] = ""
            malformed = True
            break
        if s[i] == '"':
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                ch = s[i]
                if ch == "\\" and i + 1 < n:
                    nxt = s[i + 1]
                    if nxt in ('"', "\\"):
                        chars.append(nxt)
                        i += 2
                        continue
                if ch == '"':
                    i += 1
                    closed = True
                    break
                chars.append(ch)
                i += 1
            if not closed or (i < n and not s[i].isspace()):
                malformed = True
                break
            parsed[key] = "".join(chars)
        else:
            val_start = i
            while i < n and not s[i].isspace():
                i += 1
            parsed[key] = s[val_start:i]

    path_val = parsed.get("path", "").strip()
    reason_val = "" if malformed else parsed.get("reason", "").strip()
    return (rule.strip(), path_val, reason_val)


def parse_waive_directives(body: str) -> list[tuple[str, str, str]]:
    """
    Extract explicit top-level `/rebut-waive ...` directives from a review body.
    Normalizes CRLF/CR to LF and skips CommonMark fenced code blocks, 4-space/tab
    indented code blocks, Markdown blockquotes, and HTML comments.
    """
    normalized = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    directives: list[tuple[str, str, str]] = []
    fence_char = ""
    fence_len = 0
    in_html_comment = False

    for raw_line in normalized.split("\n"):
        if fence_char:
            stripped = raw_line.lstrip(" ")
            indent = len(raw_line) - len(stripped)
            if indent <= 3:
                rest_after_run = stripped.lstrip(fence_char)
                run_len = len(stripped) - len(rest_after_run)
                if run_len >= fence_len and rest_after_run.strip() == "":
                    fence_char = ""
                    fence_len = 0
            continue

        if not in_html_comment:
            m_open = FENCE_OPEN_RE.match(raw_line)
            if m_open:
                marker = m_open.group(1)
                info = m_open.group(2)
                # CommonMark: backtick fence info string cannot contain backticks
                if marker[0] == "~" or "`" not in info:
                    fence_char = marker[0]
                    fence_len = len(marker)
                    continue

        if raw_line.startswith("    ") or raw_line.startswith("\t"):
            continue

        cleaned, in_html_comment = _strip_html_comments_line(raw_line, in_html_comment)
        if BLOCKQUOTE_RE.match(cleaned):
            continue

        m_dir = DIRECTIVE_PREFIX_RE.match(cleaned)
        if m_dir:
            rest = m_dir.group(1) or ""
            directives.append(_parse_directive_args(rest))

    return directives


def build_waiver_file(
    reviews: list[dict[str, Any]],
    pr_head_sha: str,
    pr_author: str,
    allowlist: set[str] | None,
    now_utc: datetime | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Build `WaiverFile` v1.0 dict (or None if 0 directives) from filtered reviews."""
    active_reviews, notices = select_active_approved_reviews(
        reviews, pr_head_sha, pr_author, allowlist
    )
    now = now_utc or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    expires_utc = (now.astimezone(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")

    waivers: list[dict[str, Any]] = []
    for rev in active_reviews:
        user = rev.get("user") or {}
        approver = str(user.get("login") or "").strip()
        try:
            rid = int(rev.get("id") or 0)
        except (TypeError, ValueError):
            rid = 0
        directives = parse_waive_directives(str(rev.get("body") or ""))
        for idx, (rule, path_val, reason_val) in enumerate(directives, start=1):
            waivers.append(
                {
                    "id": f"gh-review-{rid}-{idx}",
                    "rule": rule,
                    "path": path_val,
                    "pr_author": pr_author.strip(),
                    "approver": approver,
                    "reason": reason_val,
                    "expires_utc": expires_utc,
                    "commit_or_base": pr_head_sha.strip(),
                }
            )
            if len(waivers) > MAX_DIRECTIVES:
                raise AutoWaiverError(
                    f"Active reviews contain more than {MAX_DIRECTIVES} `/rebut-waive` directives (fail-closed safety cap)."
                )

    if not waivers:
        return None, notices

    payload: dict[str, Any] = {"schema_version": "1.0", "waivers": waivers}
    encoded = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    if len(encoded) > MAX_WAIVER_JSON_BYTES:
        raise AutoWaiverError(
            f"Generated auto-waiver JSON ({len(encoded)} bytes) exceeds {MAX_WAIVER_JSON_BYTES}-byte safety cap (fail-closed)."
        )
    return payload, notices


def _write_atomic(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, dest)


def _write_error_summary(err_md_path: str, message: str) -> None:
    if not err_md_path:
        return
    try:
        md = (
            "## Rebut Auto-Waiver — `ERROR` (exit `2`)\n\n"
            f"> **Fail-Closed Auto-Waiver Error:** {message}\n"
        )
        _write_atomic(Path(err_md_path), md.encode("utf-8"))
    except OSError:
        pass


def main() -> int:
    out_waiver = os.environ.get("OUT_WAIVER_FILE", "").strip()
    out_err_md = os.environ.get("OUT_ERROR_MD", "").strip()

    try:
        token = os.environ.get("GH_TOKEN", "").strip()
        if not token:
            raise AutoWaiverError("Missing `GH_TOKEN` (`github-token` input) required for `auto-waive-from-reviews`.")

        api_url = validate_api_url(os.environ.get("GH_API_URL", ""))
        repo = os.environ.get("GH_REPO", "").strip()
        if not REPO_RE.match(repo):
            raise AutoWaiverError(f"Invalid `GH_REPO` value: {repo!r}")

        pr_number = os.environ.get("PR_NUMBER", "").strip()
        if not PR_NUM_RE.match(pr_number):
            raise AutoWaiverError(f"Invalid `PR_NUMBER` value: {pr_number!r}")

        pr_head_sha = os.environ.get("PR_HEAD_SHA", "").strip()
        if not SHA40_RE.match(pr_head_sha):
            raise AutoWaiverError(f"Invalid 40-hex `PR_HEAD_SHA`: {pr_head_sha!r}")

        pr_author = os.environ.get("PR_AUTHOR_LOGIN", "").strip()
        if not pr_author:
            raise AutoWaiverError("Missing `PR_AUTHOR_LOGIN` for Maker-Checker self-approval enforcement.")

        if not out_waiver:
            raise AutoWaiverError("Missing `OUT_WAIVER_FILE` destination path.")

        allowlist = parse_allowlist(os.environ.get("WAIVER_APPROVERS", ""))
        reviews = fetch_pr_and_reviews(api_url, repo, pr_number, token, pr_head_sha)
        waiver_obj, notices = build_waiver_file(reviews, pr_head_sha, pr_author, allowlist)

        for note in notices:
            print(f"::notice::Rebut Auto-Waiver: {note}", file=sys.stderr)

        out_path = Path(out_waiver)
        if waiver_obj is None:
            if out_path.exists():
                out_path.unlink()
            return 0

        encoded = json.dumps(waiver_obj, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        _write_atomic(out_path, encoded)
        print(
            f"::notice::Rebut Auto-Waiver: synthesized {len(waiver_obj['waivers'])} waiver directive(s) for commit {pr_head_sha[:10]}.",
            file=sys.stderr,
        )
        return 0
    except AutoWaiverError as exc:
        if out_waiver:
            try:
                Path(out_waiver).unlink(missing_ok=True)
            except OSError:
                pass
        _write_error_summary(out_err_md, str(exc))
        print(f"::error::REBUT AUTO-WAIVER ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
