#!/usr/bin/env python3
"""
Automated GitHub Maker-Checker Waiver Synthesizer for Rebut PR Gate.

Uses GitHub GraphQL (with default `GITHUB_TOKEN`, zero admin PAT required) to fetch live PR
state, repository owner type, and paginated state-changing reviews (`APPROVED`,
`CHANGES_REQUESTED`, `DISMISSED` — filtering `COMMENTED` spam server-side) including
`lastEditedAt`. Enforces fail-closed security invariants:
  1. Live PR must be `OPEN` with `headRefOid == PR_HEAD_SHA` (blocks stale webhook races).
  2. Rejects any edited review (`lastEditedAt != null`) to prevent collaborator review-body
     forgery (any write-access dev on GitHub can edit another user's PR review body).
  3. Organization repositories MUST set explicit `waiver-approvers` (GitHub never assigns
     `authorAssociation == OWNER` on org repos); personal repos default to `OWNER`-only.
  4. Enforces latest state-changing review per user + multi-reviewer `CHANGES_REQUESTED` veto.
  5. Anchors `expires_utc` strictly to each review's `submittedAt + 24h` (non-rolling TTL).
  6. Ignores CommonMark fenced code blocks, indented code, blockquotes, and HTML comments.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

MAX_PAGES = 10
MAX_DIRECTIVES = 50
MAX_WAIVER_JSON_BYTES = 65_536
MAX_API_RESPONSE_BYTES = 10 * 1024 * 1024
API_TIMEOUT_SECS = 15
WAIVER_TTL_HOURS = 24
TRANSIENT_HTTP_CODES = frozenset({500, 502, 503, 504})

LOGIN_RE = re.compile(r"^(?!.*--)[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}\Z")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
PR_NUM_RE = re.compile(r"^[1-9][0-9]*\Z")
FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
BLOCKQUOTE_RE = re.compile(r"^ {0,3}>")
DIRECTIVE_PREFIX_RE = re.compile(r"^ {0,3}/rebut-waive(?:[ \t]+(.*)|[ \t]*)$")

GRAPHQL_QUERY = """
query($owner: String!, $name: String!, $pr: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    owner {
      __typename
      login
    }
    pullRequest(number: $pr) {
      state
      headRefOid
      reviews(
        first: 100
        after: $cursor
        states: [APPROVED, CHANGES_REQUESTED, DISMISSED]
      ) {
        pageInfo {
          hasNextPage
          endCursor
        }
        nodes {
          fullDatabaseId
          state
          submittedAt
          lastEditedAt
          commit {
            oid
          }
          author {
            __typename
            login
          }
          authorAssociation
          body
        }
      }
    }
  }
}
"""


class AutoWaiverError(RuntimeError):
    """Fail-closed configuration, API, freshness, or safety-cap error (exit 2)."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise AutoWaiverError(
            f"Refusing HTTP {code} redirect while calling GitHub API (prevents GH_TOKEN forwarding)."
        )


def sanitize_workflow_cmd(text: str) -> str:
    return (text or "").replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def parse_allowlist(raw: str) -> set[str] | None:
    """Parse optional comma-separated `waiver-approvers` allowlist (None => personal-repo OWNER only)."""
    if "\n" in raw or "\r" in raw:
        raise AutoWaiverError("`waiver-approvers` contains forbidden newline characters (fail-closed).")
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
    """Validate API/GraphQL endpoint strictly with urlsplit (blocks localhost.evil.tld & userinfo)."""
    url = raw_url.strip().rstrip("/")
    if not url or any(ch.isspace() for ch in url):
        raise AutoWaiverError(f"Invalid empty or whitespace GitHub API URL: {raw_url!r}")
    parsed = urllib.parse.urlsplit(url)
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise AutoWaiverError(f"Refusing GitHub API URL with credentials/query/fragment: {raw_url!r}")
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and bool(host):
        return url
    if parsed.scheme == "http" and host in {"127.0.0.1", "localhost"}:
        return url
    raise AutoWaiverError(f"Refusing non-HTTPS GitHub API URL: {raw_url!r}")


def resolve_graphql_url(api_url: str, graphql_url_env: str = "") -> str:
    if graphql_url_env.strip():
        return validate_api_url(graphql_url_env)
    base = validate_api_url(api_url)
    if base.endswith("/graphql"):
        return base
    if base.endswith("/api/v3"):
        return base[:-7] + "/api/graphql"
    return base + "/graphql"


def parse_rfc3339_utc(raw: str) -> datetime | None:
    s = (raw or "").strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _github_post_graphql(url: str, token: str, payload: dict[str, Any]) -> dict[str, Any]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    body_bytes = json.dumps(payload).encode("utf-8")
    last_err: Exception | None = None

    for attempt in range(3):
        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "rebut-pr-gate-auto-waiver",
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=API_TIMEOUT_SECS) as resp:
                status = getattr(resp, "status", 200)
                raw = resp.read(MAX_API_RESPONSE_BYTES + 1)
                if len(raw) > MAX_API_RESPONSE_BYTES:
                    raise AutoWaiverError(
                        f"GitHub GraphQL response exceeded {MAX_API_RESPONSE_BYTES}-byte limit."
                    )
                if status != 200:
                    raise AutoWaiverError(f"GitHub GraphQL returned HTTP {status} for {url}")
                data = json.loads(raw.decode("utf-8", errors="replace"))
                if not isinstance(data, dict):
                    raise AutoWaiverError("GitHub GraphQL returned non-object JSON payload.")
                if data.get("errors"):
                    msgs = "; ".join(str(e.get("message") or e) for e in data["errors"][:3])
                    raise AutoWaiverError(f"GitHub GraphQL query error: {msgs}")
                return data
        except AutoWaiverError:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code in TRANSIENT_HTTP_CODES and attempt < 2:
                last_err = exc
                time.sleep(1.0 * (attempt + 1))
                continue
            raise AutoWaiverError(
                f"GitHub GraphQL HTTP {exc.code} while fetching {url} (ensure `pull-requests: read` and valid github-token)."
            ) from exc
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
            if attempt < 2:
                last_err = exc
                time.sleep(1.0 * (attempt + 1))
                continue
            raise AutoWaiverError(f"GitHub GraphQL network/read error while fetching {url}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise AutoWaiverError(f"Malformed JSON response from GitHub GraphQL {url}: {exc}") from exc

    raise AutoWaiverError(f"GitHub GraphQL failed after retries: {last_err}")


def fetch_pr_and_reviews(
    graphql_url: str,
    repo: str,
    pr_number: str,
    token: str,
    expected_head_sha: str,
    allowlist: set[str] | None,
) -> tuple[list[dict[str, Any]], str]:
    """
    Fetch live PR state, repository owner type (`User` vs `Organization`), and paginated
    state-changing PR reviews via GitHub GraphQL.
    """
    owner, name = repo.split("/", 1)
    pr_int = int(pr_number)
    reviews: list[dict[str, Any]] = []
    owner_type = ""
    cursor: str | None = None

    for page in range(1, MAX_PAGES + 1):
        resp = _github_post_graphql(
            graphql_url,
            token,
            {
                "query": GRAPHQL_QUERY,
                "variables": {"owner": owner, "name": name, "pr": pr_int, "cursor": cursor},
            },
        )
        repo_node = (resp.get("data") or {}).get("repository")
        if not isinstance(repo_node, dict):
            raise AutoWaiverError(f"GitHub GraphQL returned no repository object for {repo}.")
        owner_type = str(((repo_node.get("owner") or {}).get("__typename")) or "").strip()
        if page == 1 and allowlist is None and owner_type == "Organization":
            raise AutoWaiverError(
                "Organization repositories never assign `author_association == OWNER` on GitHub. "
                "Configure explicit `waiver-approvers` (comma-separated GitHub logins) alongside `auto-waive-from-reviews: 'true'`."
            )

        pr_node = repo_node.get("pullRequest")
        if not isinstance(pr_node, dict):
            raise AutoWaiverError(f"GitHub GraphQL returned no pullRequest #{pr_number} for {repo}.")

        pr_state = str(pr_node.get("state") or "").upper()
        if pr_state != "OPEN":
            raise AutoWaiverError(
                f"PR #{pr_number} is no longer open (live state={pr_state!r}); refusing stale auto-waiver synthesis."
            )
        live_sha = str(pr_node.get("headRefOid") or "").strip()
        if not SHA40_RE.match(live_sha) or live_sha.lower() != expected_head_sha.lower():
            raise AutoWaiverError(
                f"Stale webhook SHA detected for PR #{pr_number}: webhook head={expected_head_sha}, live head={live_sha or '<missing>'} (fail-closed)."
            )

        rev_conn = pr_node.get("reviews") or {}
        nodes = rev_conn.get("nodes") or []
        if not isinstance(nodes, list):
            raise AutoWaiverError("GitHub GraphQL reviews.nodes was not a list.")
        for node in nodes:
            if not isinstance(node, dict):
                continue
            raw_id = node.get("fullDatabaseId")
            if raw_id is None:
                raw_id = node.get("databaseId")
            try:
                rid = int(raw_id)
                if rid <= 0:
                    raise ValueError("non-positive review id")
            except (TypeError, ValueError) as exc:
                raise AutoWaiverError(
                    f"GitHub GraphQL review node returned missing or invalid fullDatabaseId={raw_id!r} (fail-closed)."
                ) from exc
            author = node.get("author")
            reviews.append(
                {
                    "id": rid,
                    "state": node.get("state"),
                    "submitted_at": node.get("submittedAt"),
                    "last_edited_at": node.get("lastEditedAt"),
                    "commit_id": (node.get("commit") or {}).get("oid") if isinstance(node.get("commit"), dict) else None,
                    "user": (
                        {"login": author.get("login"), "type": author.get("__typename")}
                        if isinstance(author, dict)
                        else None
                    ),
                    "author_association": node.get("authorAssociation"),
                    "body": node.get("body"),
                }
            )

        page_info = rev_conn.get("pageInfo") or {}
        has_next = bool(page_info.get("hasNextPage"))
        cursor = page_info.get("endCursor")
        if not has_next:
            break
        if page == MAX_PAGES or not cursor:
            raise AutoWaiverError(
                f"PR #{pr_number} exceeds the {MAX_PAGES * 100}-review pagination limit; pass an explicit external `waiver-file` instead (fail-closed)."
            )

    return reviews, owner_type


def _is_authorized_reviewer(
    login: str,
    user_type: str,
    assoc: str,
    pr_author_low: str,
    allowlist: set[str] | None,
) -> bool:
    if user_type != "User" or not login or login.lower() == pr_author_low:
        return False
    if allowlist is not None:
        return login.lower() in allowlist
    return assoc == "OWNER"


def select_active_approved_reviews(
    reviews: list[dict[str, Any]],
    pr_head_sha: str,
    pr_author: str,
    allowlist: set[str] | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """
    Apply GitHub's review state machine + 6-gate Maker-Checker authorization filter:
      1. Keep latest state-changing review per user (`APPROVED`, `CHANGES_REQUESTED`, `DISMISSED`),
         sorted by parsed UTC `submitted_at` + numeric `id`.
      2. Multi-reviewer veto: if ANY authorized reviewer's latest state is `CHANGES_REQUESTED`,
         suppress all auto-waivers on this PR.
      3. Require latest state == `APPROVED` and `commit_id == pr_head_sha`.
      4. Reject any edited review (`last_edited_at` non-null) to prevent collaborator review-body forgery.
      5. Require `user.type == "User"` and `login != pr_author`.
      6. Require `login in allowlist` (when `waiver-approvers` set) else `author_association == "OWNER"`.
    """
    notices: list[str] = []
    state_changing: list[tuple[datetime, int, str, dict[str, Any]]] = []
    epoch_zero = datetime(1970, 1, 1, tzinfo=timezone.utc)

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
        sub_dt = parse_rfc3339_utc(str(rev.get("submitted_at") or "")) or epoch_zero
        try:
            rid = int(rev.get("id"))
            if rid <= 0:
                raise ValueError("non-positive review id")
        except (TypeError, ValueError) as exc:
            raise AutoWaiverError(
                f"Active approved review by `{approver}` is missing a valid positive review ID (fail-closed)."
            ) from exc
        state_changing.append((sub_dt, rid, login.lower(), rev))

    state_changing.sort(key=lambda item: (item[0], item[1]))
    latest_by_user: dict[str, tuple[datetime, int, dict[str, Any]]] = {}
    for sub_dt, rid, login_low, rev in state_changing:
        latest_by_user[login_low] = (sub_dt, rid, rev)

    ordered_latest = sorted(latest_by_user.values(), key=lambda item: (item[0], item[1]))
    expected_sha_low = pr_head_sha.lower()
    pr_author_low = pr_author.strip().lower()

    # Gate 2: Multi-reviewer veto — any authorized reviewer requesting changes blocks auto-waivers.
    for _, rid, rev in ordered_latest:
        state = str(rev.get("state") or "").upper()
        if state != "CHANGES_REQUESTED":
            continue
        user = rev.get("user") or {}
        login = str(user.get("login") or "").strip()
        user_type = str(user.get("type") or "").strip()
        assoc = str(rev.get("author_association") or "").strip().upper()
        if _is_authorized_reviewer(login, user_type, assoc, pr_author_low, allowlist):
            notices.append(
                f"Auto-waivers suppressed: authorized reviewer `{login}` has an active CHANGES_REQUESTED review (#{rid})."
            )
            return [], notices

    active: list[dict[str, Any]] = []
    for _, rid, rev in ordered_latest:
        state = str(rev.get("state") or "").upper()
        if state != "APPROVED":
            continue
        user = rev.get("user") or {}
        login = str(user.get("login") or "").strip()
        user_type = str(user.get("type") or "").strip()
        commit_id = str(rev.get("commit_id") or "").strip()
        assoc = str(rev.get("author_association") or "").strip().upper()
        last_edited = rev.get("last_edited_at")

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
            notices.append(f"Skipped self-approval review #{rid} by PR author `{login}`.")
            continue
        if allowlist is not None:
            if login.lower() not in allowlist:
                notices.append(
                    f"Skipped approval review #{rid} by `{login}` (not listed in `waiver-approvers`)."
                )
                continue
        elif assoc != "OWNER":
            notices.append(
                f"Skipped approval review #{rid} by `{login}` (author_association={assoc or '<none>'}; personal repos require OWNER and org repos require `waiver-approvers`)."
            )
            continue
        if last_edited is not None and str(last_edited).strip() != "":
            notices.append(
                f"Skipped edited approval review #{rid} by `{login}` (lastEditedAt={last_edited}; edited reviews are blocked fail-closed to prevent collaborator review-body forgery — submit a fresh unedited Approve review)."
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


def _parse_directive_args_with_error(rest: str) -> tuple[str, str, str, str | None]:
    """
    Tokenize `<RULE> path=<PATH> reason="<TEXT>"` (accepting path/reason in either order).
    Returns `(rule, path, reason, syntax_error)`. Malformed directives still return a tuple
    (with empty invalid reason) so `waivers.rs` reports explicit fail-closed `WAIVER_*`
    diagnostics in the PR comment while `auto_waiver.py` emits a clear syntax notice.
    """
    s = rest.strip()
    if not s:
        return ("", "", "", 'missing arguments; expected `<RULE> path=<PATH> reason="<text>"`')

    i = 0
    n = len(s)
    while i < n and not s[i].isspace():
        i += 1
    rule = s[:i]
    if "=" in rule:
        return ("", "", "", f"expected `<RULE>` first before `{rule}`")

    parsed: dict[str, str] = {}
    syntax_err: str | None = None

    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        key_start = i
        while i < n and s[i] not in "= \t":
            i += 1
        raw_tok = s[key_start:i]
        key = raw_tok.lower()
        if i >= n or s[i] != "=":
            syntax_err = (
                f"unexpected trailing token `{raw_tok}` (keep punctuation inside quotes)"
                if parsed
                else f"missing `=` after token `{raw_tok}`"
            )
            break
        if key not in {"path", "reason"} or key in parsed:
            syntax_err = f"unknown or duplicate argument `{raw_tok}=` (only `path=` and `reason=` are allowed)"
            break
        i += 1
        if i >= n:
            parsed[key] = ""
            syntax_err = f"missing value after `{key}=`"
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
            if not closed:
                syntax_err = f"unclosed double quote in `{key}=`"
                break
            if i < n and not s[i].isspace():
                syntax_err = f"unexpected characters immediately after closing quote in `{key}=`"
                break
            parsed[key] = "".join(chars)
        else:
            val_start = i
            while i < n and not s[i].isspace():
                i += 1
            parsed[key] = s[val_start:i]

    path_val = parsed.get("path", "").strip()
    reason_val = "" if syntax_err is not None else parsed.get("reason", "").strip()
    return (rule.strip(), path_val, reason_val, syntax_err)


def _parse_directive_args(rest: str) -> tuple[str, str, str]:
    rule, path_val, reason_val, _ = _parse_directive_args_with_error(rest)
    return (rule, path_val, reason_val)


def parse_waive_directives_with_errors(body: str) -> list[tuple[str, str, str, str | None]]:
    """
    Extract explicit top-level `/rebut-waive ...` directives from a review body along with
    optional syntax-error diagnostics. Normalizes CRLF/CR to LF and skips CommonMark fenced
    code blocks, 4-space/tab indented code blocks, Markdown blockquotes, and HTML comments
    without leaking comment state across blockquotes or indented closing `-->`.
    """
    normalized = (body or "").replace("\r\n", "\n").replace("\r", "\n")
    directives: list[tuple[str, str, str, str | None]] = []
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

        if in_html_comment:
            # Close multi-line HTML comments even on indented lines (e.g., `    -->`).
            cleaned, in_html_comment = _strip_html_comments_line(raw_line, True)
            if in_html_comment or raw_line.startswith(("    ", "\t")) or BLOCKQUOTE_RE.match(cleaned):
                continue
        else:
            m_open = FENCE_OPEN_RE.match(raw_line)
            if m_open:
                marker = m_open.group(1)
                info = m_open.group(2)
                if marker[0] == "~" or "`" not in info:
                    fence_char = marker[0]
                    fence_len = len(marker)
                    continue
            if raw_line.startswith(("    ", "\t")):
                continue
            # Skip blockquotes BEFORE scanning HTML comments so `> <!--` cannot leak state.
            if BLOCKQUOTE_RE.match(raw_line):
                continue
            cleaned, in_html_comment = _strip_html_comments_line(raw_line, False)
            if BLOCKQUOTE_RE.match(cleaned):
                continue

        m_dir = DIRECTIVE_PREFIX_RE.match(cleaned)
        if m_dir:
            rest = m_dir.group(1) or ""
            directives.append(_parse_directive_args_with_error(rest))

    return directives


def parse_waive_directives(body: str) -> list[tuple[str, str, str]]:
    """Extract top-level `/rebut-waive ...` directives as `(rule, path, reason)` 3-tuples."""
    return [(r, p, reas) for (r, p, reas, _) in parse_waive_directives_with_errors(body)]


def build_waiver_file(
    reviews: list[dict[str, Any]],
    pr_head_sha: str,
    pr_author: str,
    allowlist: set[str] | None,
    ttl_hours: int = WAIVER_TTL_HOURS,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Build `WaiverFile` v1.0 dict (or None if 0 directives) anchored to review `submitted_at` + TTL."""
    active_reviews, notices = select_active_approved_reviews(
        reviews, pr_head_sha, pr_author, allowlist
    )

    waivers: list[dict[str, Any]] = []
    for rev in active_reviews:
        user = rev.get("user") or {}
        approver = str(user.get("login") or "").strip()
        try:
            rid = int(rev.get("id"))
            if rid <= 0:
                raise ValueError("non-positive review id")
        except (TypeError, ValueError) as exc:
            raise AutoWaiverError(
                f"Active approved review by `{approver}` is missing a valid positive review ID (fail-closed)."
            ) from exc
        directives = parse_waive_directives_with_errors(str(rev.get("body") or ""))
        if not directives:
            continue
        sub_dt = parse_rfc3339_utc(str(rev.get("submitted_at") or ""))
        if sub_dt is None:
            raise AutoWaiverError(
                f"Active approved review #{rid} by `{approver}` is missing a valid RFC 3339 `submitted_at` timestamp (fail-closed)."
            )
        expires_utc = (sub_dt + timedelta(hours=ttl_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

        for idx, (rule, path_val, reason_val, syntax_err) in enumerate(directives, start=1):
            if syntax_err is not None:
                notices.append(
                    f"Malformed `/rebut-waive` directive #{idx} in review #{rid} by `{approver}`: {syntax_err}. "
                    'Expected: `/rebut-waive <RULE> path=<PATH> reason="<text >= 12 chars>"`.'
                )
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
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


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
    out_notices_md = os.environ.get("OUT_NOTICES_MD", "").strip()

    try:
        token = os.environ.get("GH_TOKEN", "").strip()
        if not token:
            raise AutoWaiverError("Missing `GH_TOKEN` (`github-token` input) required for `auto-waive-from-reviews`.")

        graphql_url = resolve_graphql_url(
            os.environ.get("GH_API_URL", ""),
            os.environ.get("GH_GRAPHQL_URL", ""),
        )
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
        reviews, _ = fetch_pr_and_reviews(
            graphql_url, repo, pr_number, token, pr_head_sha, allowlist
        )
        waiver_obj, notices = build_waiver_file(reviews, pr_head_sha, pr_author, allowlist)

        for note in notices:
            print(f"::notice::Rebut Auto-Waiver: {sanitize_workflow_cmd(note)}", file=sys.stderr)

        if out_notices_md and notices:
            md_notes = "### Auto-Waiver Review Filter Notices\n\n" + "".join(
                f"- {note}\n" for note in notices[:20]
            )
            _write_atomic(Path(out_notices_md), md_notes.encode("utf-8"))

        out_path = Path(out_waiver)
        if waiver_obj is None:
            out_path.unlink(missing_ok=True)
            return 0

        encoded = json.dumps(waiver_obj, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
        _write_atomic(out_path, encoded)
        print(
            f"::notice::Rebut Auto-Waiver: synthesized {len(waiver_obj['waivers'])} waiver directive(s) for commit {pr_head_sha[:10]}.",
            file=sys.stderr,
        )
        return 0
    except Exception as exc:
        if out_waiver:
            try:
                Path(out_waiver).unlink(missing_ok=True)
            except OSError:
                pass
        msg = str(exc)
        _write_error_summary(out_err_md, msg)
        print(f"::error::REBUT AUTO-WAIVER ERROR: {sanitize_workflow_cmd(msg)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
