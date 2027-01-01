#!/usr/bin/env python3
"""
Comprehensive Unit, Adversarial, GraphQL HTTP-Mock, Rust-Parity, Action-Step Bash,
and Live-Binary E2E Tests for Wave 2 GitHub Maker-Checker Auto-Waiver
(`.github/scripts/auto_waiver.py`, `.github/scripts/render_pr_comment.py`, and `action.yml`).

Run:
    python -m unittest -v tests/action_auto_waiver_test.py
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / ".github" / "scripts"
WAIVER_RULES_RS = REPO_ROOT / "src" / "engines" / "pr_gate" / "waiver_rules.rs"


def _load_script_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


auto_waiver = _load_script_module("rebut_auto_waiver", SCRIPTS_DIR / "auto_waiver.py")
render_pr_comment = _load_script_module("rebut_render_pr_comment", SCRIPTS_DIR / "render_pr_comment.py")

HEAD_SHA = "a" * 40
OLD_SHA = "b" * 40
NOW_ISO = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _find_rebut_binary() -> str:
    env_bin = os.environ.get("REBUT_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    exe = "rebut.exe" if os.name == "nt" else "rebut"
    for cand in (
        REPO_ROOT / "target" / "release" / exe,
        REPO_ROOT / "target" / "debug" / exe,
    ):
        if cand.is_file():
            return str(cand)
    found = shutil.which("rebut")
    if found:
        return found
    raise FileNotFoundError("rebut binary not found via REBUT_BIN, target/release, target/debug, or PATH")


def _find_real_bash() -> str | None:
    bash_bin = shutil.which("bash")
    if os.name == "nt" and (not bash_bin or "system32" in bash_bin.lower()):
        git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
        return str(git_bash) if git_bash.is_file() else None
    return bash_bin


def _mk_review(
    rid: int,
    login: str,
    state: str = "APPROVED",
    commit_id: str = HEAD_SHA,
    assoc: str = "OWNER",
    body: str = "",
    submitted_at: str | None = NOW_ISO,
    user_type: str = "User",
    last_edited_at: str | None = None,
) -> dict[str, Any]:
    return {
        "id": rid,
        "user": {"login": login, "type": user_type},
        "state": state,
        "commit_id": commit_id,
        "author_association": assoc,
        "body": body,
        "submitted_at": submitted_at,
        "last_edited_at": last_edited_at,
    }


def _mk_gql_review(
    rid: int,
    login: str,
    state: str = "APPROVED",
    commit_id: str = HEAD_SHA,
    assoc: str = "OWNER",
    body: str = "",
    submitted_at: str | None = NOW_ISO,
    typename: str = "User",
    last_edited_at: str | None = None,
) -> dict[str, Any]:
    return {
        "fullDatabaseId": str(rid),
        "state": state,
        "submittedAt": submitted_at,
        "lastEditedAt": last_edited_at,
        "commit": {"oid": commit_id},
        "author": {"__typename": typename, "login": login},
        "authorAssociation": assoc,
        "body": body,
    }


class TestAllowlistAndValidation(unittest.TestCase):
    def test_empty_returns_none_for_owner_default(self) -> None:
        self.assertIsNone(auto_waiver.parse_allowlist(""))

    def test_whitespace_only_fails_closed(self) -> None:
        with self.assertRaises(auto_waiver.AutoWaiverError):
            auto_waiver.parse_allowlist("   \t ")

    def test_valid_allowlist_strips_at_and_lowercases(self) -> None:
        parsed = auto_waiver.parse_allowlist(" @Alice , Bob-1, x ")
        self.assertEqual(parsed, {"alice", "bob-1", "x"})

    def test_malformed_allowlist_entries_fail_closed(self) -> None:
        for bad in (",", "alice,,bob", "alice,", ",alice", "-lead", "trail-", "bad--user", "bot[bot]", "bad user", "alice\n"):
            with self.subTest(bad=bad):
                with self.assertRaises(auto_waiver.AutoWaiverError):
                    auto_waiver.parse_allowlist(bad)

    def test_api_url_validation_blocks_ssrf_prefixes_and_credentials(self) -> None:
        self.assertEqual(auto_waiver.validate_api_url("https://api.github.com/"), "https://api.github.com")
        self.assertEqual(auto_waiver.validate_api_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")
        self.assertEqual(auto_waiver.validate_api_url("http://localhost:9000/"), "http://localhost:9000")
        for bad in (
            "http://evil.example.com",
            "http://localhost.attacker.tld",
            "http://127.0.0.1.attacker.tld",
            "http://localhost@attacker.tld",
            "https://user:pass@api.github.com",
            "https://api.github.com?foo=bar",
            "https://api.github.com#frag",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(auto_waiver.AutoWaiverError):
                    auto_waiver.validate_api_url(bad)


class TestReviewStateMachineAndAuth(unittest.TestCase):
    def test_default_owner_only_blocks_member_and_collaborator(self) -> None:
        valid_body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        reviews = [
            _mk_review(1, "owner1", assoc="OWNER", body=valid_body),
            _mk_review(2, "member1", assoc="MEMBER", body=valid_body),
            _mk_review(3, "collab1", assoc="COLLABORATOR", body=valid_body),
            _mk_review(4, "rando", assoc="NONE", body=valid_body),
            _mk_review(5, "contrib", assoc="CONTRIBUTOR", body=valid_body),
        ]
        wf, notices = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=None)
        assert wf is not None
        self.assertEqual([w["approver"] for w in wf["waivers"]], ["owner1"])
        self.assertGreaterEqual(len(notices), 4)

    def test_explicit_allowlist_overrides_owner_default(self) -> None:
        valid_body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        reviews = [
            _mk_review(1, "owner1", assoc="OWNER", body=valid_body),
            _mk_review(2, "member1", assoc="MEMBER", body=valid_body),
            _mk_review(3, "collab1", assoc="COLLABORATOR", body=valid_body),
        ]
        allow = auto_waiver.parse_allowlist("member1,collab1")
        wf, _ = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=allow)
        assert wf is not None
        self.assertEqual([w["approver"] for w in wf["waivers"]], ["member1", "collab1"])

    def test_edited_review_blocked_fail_closed_against_forgery(self) -> None:
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Forged via collaborator edit"'
        reviews = [
            _mk_review(1, "owner1", assoc="OWNER", body=body, last_edited_at="2026-12-31T10:05:00Z"),
        ]
        wf, notices = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=None)
        self.assertIsNone(wf)
        self.assertTrue(any("edited approval review" in n for n in notices))

    def test_multi_reviewer_changes_requested_veto_suppresses_waivers(self) -> None:
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        reviews = [
            _mk_review(1, "rev1", state="APPROVED", assoc="MEMBER", body=body, submitted_at="2026-12-31T10:00:00Z"),
            _mk_review(2, "rev2", state="CHANGES_REQUESTED", assoc="MEMBER", body="Do not waive", submitted_at="2026-12-31T10:01:00Z"),
        ]
        allow = auto_waiver.parse_allowlist("rev1,rev2")
        wf, notices = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=allow)
        self.assertIsNone(wf)
        self.assertTrue(any("CHANGES_REQUESTED" in n for n in notices))

    def test_stale_commit_bot_and_self_approval_blocked(self) -> None:
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        reviews = [
            _mk_review(1, "stale_owner", commit_id=OLD_SHA, assoc="OWNER", body=body),
            _mk_review(2, "review-bot", user_type="Bot", assoc="OWNER", body=body),
            _mk_review(3, "Alice", assoc="OWNER", body=body),
        ]
        wf, notices = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=None)
        self.assertIsNone(wf)
        self.assertEqual(len(notices), 3)

    def test_review_state_transitions_and_null_fields(self) -> None:
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        reviews = [
            # Non-authorized user requests changes -> does NOT veto authorized owner
            _mk_review(5, "outsider", state="CHANGES_REQUESTED", assoc="NONE", submitted_at="2026-12-31T10:09:00Z"),
            # User carol's review was dismissed -> REVOKED
            _mk_review(20, "carol", state="DISMISSED", submitted_at="2026-12-31T10:01:00Z", body=body),
            # User dave approves with directive, then posts a COMMENTED review -> REMAINS ACTIVE
            _mk_review(30, "dave", state="APPROVED", submitted_at="2026-12-31T10:02:00Z", body=body),
            _mk_review(31, "dave", state="COMMENTED", submitted_at="2026-12-31T10:06:00Z", body="Looks good"),
            # User erin approves with directive, then re-approves plain LGTM -> SUPERSEDED (0 directives)
            _mk_review(40, "erin", state="APPROVED", submitted_at="2026-12-31T10:03:00Z", body=body),
            _mk_review(41, "erin", state="APPROVED", submitted_at="2026-12-31T10:07:00Z", body="LGTM"),
            # Deleted user & PENDING null submitted_at -> MUST NOT CRASH
            {"id": 50, "user": None, "state": "APPROVED", "commit_id": HEAD_SHA, "submitted_at": "2026-12-31T10:04:00Z", "body": body},
            _mk_review(51, "frank", state="PENDING", submitted_at=None, body=body),
        ]
        wf, _ = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=None)
        assert wf is not None
        self.assertEqual(len(wf["waivers"]), 1)
        self.assertEqual(wf["waivers"][0]["approver"], "dave")
        self.assertEqual(wf["waivers"][0]["id"], "gh-review-30-1")

    def test_plain_lgtm_approval_returns_none(self) -> None:
        reviews = [_mk_review(1, "owner1", assoc="OWNER", body="LGTM! Ship it.")]
        wf, _ = auto_waiver.build_waiver_file(reviews, HEAD_SHA, "alice", allowlist=None)
        self.assertIsNone(wf)


class TestDirectiveParserAndCaps(unittest.TestCase):
    def test_crlf_multiline_swapped_order_and_escaped_quotes(self) -> None:
        body = (
            "Approved after review.\r\n"
            '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Removed \\"legacy\\" module in RFC-42"\r\n'
            '  /rebut-waive TEST_CASE_REMOVED_OR_MERGED reason="Merged into unified suite" path="tests/my suite.py"\r\n'
        )
        got = auto_waiver.parse_waive_directives(body)
        self.assertEqual(
            got,
            [
                ("TEST_FILE_DELETED", "tests/old.py", 'Removed "legacy" module in RFC-42'),
                ("TEST_CASE_REMOVED_OR_MERGED", "tests/my suite.py", "Merged into unified suite"),
            ],
        )

    def test_malformed_trailing_token_emits_syntax_notice_and_fails_closed(self) -> None:
        bad_body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Intentional test deletion verified" .'
        wf, notices = auto_waiver.build_waiver_file(
            [_mk_review(77, "owner1", assoc="OWNER", body=bad_body)],
            HEAD_SHA,
            "alice",
            allowlist=None,
        )
        assert wf is not None
        self.assertEqual(wf["waivers"][0]["reason"], "")
        self.assertTrue(
            any("Malformed `/rebut-waive` directive #1" in n and "unexpected trailing token `.`" in n for n in notices),
            f"Expected explicit syntax notice, got: {notices}",
        )

        # Punctuation INSIDE the quotes parses cleanly with zero syntax notices.
        good_body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Intentional test deletion verified."'
        wf_ok, notices_ok = auto_waiver.build_waiver_file(
            [_mk_review(78, "owner1", assoc="OWNER", body=good_body)],
            HEAD_SHA,
            "alice",
            allowlist=None,
        )
        assert wf_ok is not None
        self.assertEqual(wf_ok["waivers"][0]["reason"], "Intentional test deletion verified.")
        self.assertEqual(notices_ok, [])

    def test_ignores_fences_indented_blockquotes_and_html_comment_edge_cases(self) -> None:
        body = "\n".join(
            [
                "```text",
                '/rebut-waive TEST_FILE_DELETED path=tests/in_fence.py reason="inside 3-backtick fence"',
                "```",
                "````markdown",
                "```",
                '/rebut-waive TEST_FILE_DELETED path=tests/in_4fence.py reason="inside 4-backtick fence"',
                "```",
                "````",
                "~~~",
                '/rebut-waive TEST_FILE_DELETED path=tests/in_tilde.py reason="inside tilde fence"',
                "~~~",
                '    /rebut-waive TEST_FILE_DELETED path=tests/indented.py reason="4-space indented code"',
                '\t/rebut-waive TEST_FILE_DELETED path=tests/tabbed.py reason="tab indented code"',
                "> <!-- unclosed html comment inside blockquote MUST NOT leak state",
                '> /rebut-waive TEST_FILE_DELETED path=tests/quoted.py reason="markdown blockquote"',
                '<!-- /rebut-waive TEST_FILE_DELETED path=tests/comment1.py reason="inline html comment" -->',
                "<!--",
                '/rebut-waive TEST_FILE_DELETED path=tests/comment2.py reason="multiline html comment"',
                "    -->",  # Indented close MUST close the HTML comment!
                '/rebut-waive TEST_FILE_DELETED path=tests/real.py reason="Actual approved waiver line"',
            ]
        )
        got = auto_waiver.parse_waive_directives(body)
        self.assertEqual(got, [("TEST_FILE_DELETED", "tests/real.py", "Actual approved waiver line")])

    def test_non_rolling_ttl_and_max_directives_and_64kb_caps(self) -> None:
        ok_body = '/rebut-waive TEST_FILE_DELETED path=tests/a.py reason="Valid reason over twelve chars"'
        wf, _ = auto_waiver.build_waiver_file(
            [_mk_review(1, "owner1", body=ok_body, submitted_at="2026-12-31T12:30:45Z")],
            HEAD_SHA,
            "alice",
            None,
        )
        assert wf is not None
        # Anchored strictly to submitted_at + 24h (non-rolling TTL)
        self.assertEqual(wf["waivers"][0]["expires_utc"], "2027-01-01T12:30:45Z")

        # Missing submitted_at fails closed
        with self.assertRaises(auto_waiver.AutoWaiverError):
            auto_waiver.build_waiver_file(
                [_mk_review(1, "owner1", body=ok_body, submitted_at=None)],
                HEAD_SHA,
                "alice",
                None,
            )

        # > 50 directives cap
        too_many = "\n".join(
            f'/rebut-waive TEST_FILE_DELETED path=tests/f{i}.py reason="Valid reason number {i:02d}"'
            for i in range(auto_waiver.MAX_DIRECTIVES + 1)
        )
        with self.assertRaises(auto_waiver.AutoWaiverError):
            auto_waiver.build_waiver_file([_mk_review(1, "owner1", body=too_many)], HEAD_SHA, "alice", None)

        # > 64 KiB JSON cap
        huge_reason = "x" * 2000
        oversized = "\n".join(
            f'/rebut-waive TEST_FILE_DELETED path=tests/f{i}.py reason="{huge_reason}"'
            for i in range(40)
        )
        with self.assertRaises(auto_waiver.AutoWaiverError):
            auto_waiver.build_waiver_file([_mk_review(1, "owner1", body=oversized)], HEAD_SHA, "alice", None)


class TestLiveGraphQLMockServer(unittest.TestCase):
    def _run_cli_with_gql(
        self,
        responses_by_cursor: dict[str | None, tuple[int, Any]],
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/graphql":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                req_obj = json.loads(self.rfile.read(length).decode("utf-8"))
                cursor = (req_obj.get("variables") or {}).get("cursor")
                status, body = responses_by_cursor.get(cursor, (404, {"errors": [{"message": "unexpected cursor"}]}))
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        td = Path(tempfile.mkdtemp(prefix="rebut_aw_gql_"))
        self.addCleanup(lambda: shutil.rmtree(td, ignore_errors=True))
        out_waiver = td / "rebut-auto-waivers.json"
        out_err = td / "err.md"
        env = dict(os.environ)
        env.update(
            {
                "GH_TOKEN": "test-token",
                "GH_API_URL": f"http://127.0.0.1:{port}",
                "GH_GRAPHQL_URL": f"http://127.0.0.1:{port}/graphql",
                "GH_REPO": "org/repo",
                "PR_NUMBER": "42",
                "PR_HEAD_SHA": HEAD_SHA,
                "PR_AUTHOR_LOGIN": "alice",
                "WAIVER_APPROVERS": "",
                "OUT_WAIVER_FILE": str(out_waiver),
                "OUT_ERROR_MD": str(out_err),
            }
        )
        if extra_env:
            env.update(extra_env)
        try:
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "auto_waiver.py")],
                env=env,
                capture_output=True,
                text=True,
            )
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)
        return proc, out_waiver, out_err

    def _gql_page(
        self,
        nodes: list[dict[str, Any]],
        *,
        owner_type: str = "User",
        state: str = "OPEN",
        head_sha: str = HEAD_SHA,
        has_next: bool = False,
        end_cursor: str | None = None,
    ) -> dict[str, Any]:
        return {
            "data": {
                "repository": {
                    "owner": {"__typename": owner_type, "login": "org"},
                    "pullRequest": {
                        "state": state,
                        "headRefOid": head_sha,
                        "reviews": {
                            "pageInfo": {"hasNextPage": has_next, "endCursor": end_cursor},
                            "nodes": nodes,
                        },
                    },
                }
            }
        }

    def test_graphql_paginated_happy_path(self) -> None:
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        # Exercise 64-bit review IDs (> 2^31 - 1) returned as strings by GitHub GraphQL `fullDatabaseId`.
        pages = {
            None: (200, self._gql_page([_mk_gql_review(3_000_000_101, "bob", body="LGTM")], has_next=True, end_cursor="c2")),
            "c2": (200, self._gql_page([_mk_gql_review(3_000_000_102, "owner1", assoc="OWNER", body=body)])),
        }
        proc, out_w, _ = self._run_cli_with_gql(pages)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(out_w.is_file())
        data = json.loads(out_w.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["waivers"][0]["approver"], "owner1")

        # Missing / invalid fullDatabaseId must fail closed (exit 2)
        bad_node = _mk_gql_review(1, "owner1", assoc="OWNER", body=body)
        bad_node["fullDatabaseId"] = None
        proc_bad, out_w_bad, _ = self._run_cli_with_gql({None: (200, self._gql_page([bad_node]))})
        self.assertEqual(proc_bad.returncode, 2)
        self.assertFalse(out_w_bad.exists())

    def test_graphql_org_repo_without_allowlist_fails_closed(self) -> None:
        pages = {None: (200, self._gql_page([], owner_type="Organization"))}
        proc, out_w, out_err = self._run_cli_with_gql(pages)
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(out_w.exists())
        self.assertTrue(out_err.is_file())
        self.assertIn("waiver-approvers", out_err.read_text(encoding="utf-8"))

        # Setting waiver-approvers succeeds on Organization repo
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        pages2 = {
            None: (200, self._gql_page([_mk_gql_review(3, "maintainer", assoc="MEMBER", body=body)], owner_type="Organization"))
        }
        proc2, out_w2, _ = self._run_cli_with_gql(pages2, extra_env={"WAIVER_APPROVERS": "maintainer"})
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        self.assertTrue(out_w2.is_file())

    def test_graphql_stale_sha_closed_403_and_pagination_cap_fail_closed(self) -> None:
        # Stale SHA
        proc, out_w, out_err = self._run_cli_with_gql({None: (200, self._gql_page([], head_sha=OLD_SHA))})
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(out_w.exists())
        self.assertTrue(out_err.is_file())

        # Closed PR
        proc2, _, _ = self._run_cli_with_gql({None: (200, self._gql_page([], state="CLOSED"))})
        self.assertEqual(proc2.returncode, 2)

        # HTTP 403
        proc3, _, _ = self._run_cli_with_gql({None: (403, {"message": "forbidden"})})
        self.assertEqual(proc3.returncode, 2)

        # Pagination > 10 pages
        ten_pages: dict[str | None, tuple[int, Any]] = {}
        cur: str | None = None
        for p in range(1, 11):
            nxt = f"c{p + 1}"
            ten_pages[cur] = (200, self._gql_page([], has_next=True, end_cursor=nxt))
            cur = nxt
        proc4, _, _ = self._run_cli_with_gql(ten_pages)
        self.assertEqual(proc4.returncode, 2)

        # Missing GH_TOKEN
        proc5, _, _ = self._run_cli_with_gql({None: (200, self._gql_page([]))}, extra_env={"GH_TOKEN": ""})
        self.assertEqual(proc5.returncode, 2)


class TestRenderPrCommentActionAndRustParity(unittest.TestCase):
    def test_rust_to_python_unwaivable_rule_parity_non_vacuous(self) -> None:
        rs_src = WAIVER_RULES_RS.read_text(encoding="utf-8")
        m_fn = re.search(
            r"pub fn is_unwaivable_security_rule\(rule: &str\) -> bool \{(.*?)\n\}",
            rs_src,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m_fn)
        fn_body = m_fn.group(1)  # type: ignore[union-attr]
        rust_prefixes = set(re.findall(r'up\.starts_with\("([^"]+)"\)', fn_body))
        m_matches = re.search(r"matches!\(\s*up\.as_str\(\),(.*?)\)", fn_body, flags=re.DOTALL)
        self.assertIsNotNone(m_matches)
        rust_exact = set(re.findall(r'"([A-Z0-9_]+)"', m_matches.group(1)))  # type: ignore[union-attr]

        self.assertGreaterEqual(len(rust_prefixes), 4)
        self.assertGreaterEqual(len(rust_exact), 16)
        self.assertEqual(set(render_pr_comment.UNWAIVABLE_PREFIXES), rust_prefixes)
        self.assertEqual(set(render_pr_comment.UNWAIVABLE_EXACT_CODES), rust_exact)

    def test_action_yml_yaml_validity_token_isolation_and_step1_guards(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("\nEOF\n", action_text)
        self.assertIn("auto-waive-from-reviews:", action_text)
        self.assertIn("waiver-approvers:", action_text)

        m_gate = re.search(
            r"- name: Run Rebut PR Gate\n(.*?)\n    - name: Upsert idempotent PR comment",
            action_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m_gate)
        gate_block = m_gate.group(1)  # type: ignore[union-attr]
        self.assertNotIn("GH_TOKEN:", gate_block)

        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError:
            if os.environ.get("CI"):
                self.fail("PyYAML MUST be installed in CI to validate action.yml and workflow YAML!")
            self.skipTest("PyYAML not installed locally")

        parsed = yaml.safe_load(action_text)
        self.assertIsInstance(parsed, dict)
        self.assertEqual(len(parsed["runs"]["steps"]), 6)

        # Also validate repository workflows parse cleanly as YAML
        for wf in (REPO_ROOT / ".github" / "workflows" / "ci.yml", REPO_ROOT / ".github" / "workflows" / "rebut-gate.yml"):
            self.assertIsInstance(yaml.safe_load(wf.read_text(encoding="utf-8")), dict)

        bash_bin = _find_real_bash()
        for step in parsed["runs"]["steps"]:
            run_body = step.get("run") or ""
            self.assertNotIn("${{", run_body, f"Step {step.get('name')!r} embeds raw Actions expression in run:")
            if bash_bin and run_body:
                res = subprocess.run([bash_bin, "-n"], input=run_body.replace("\r\n", "\n"), capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"bash -n failed on step {step.get('name')!r}: {res.stderr}")

        # Execute Step 1 (`validate`) live bash tests against security boundary violations
        if bash_bin:
            validate_script = parsed["runs"]["steps"][0]["run"].replace("\r\n", "\n")
            with tempfile.TemporaryDirectory(prefix="rebut_val_step_") as td:
                gh_out = Path(td) / "gh_out.txt"
                base_env = dict(os.environ)
                base_env.update(
                    {
                        "GITHUB_OUTPUT": str(gh_out),
                        "EVENT_NAME": "pull_request",
                        "PR_NUMBER": "12",
                        "INPUT_BASE": "",
                        "INPUT_HEAD": "",
                        "INPUT_PATH": ".",
                        "INPUT_MUTATE_PATHS": "",
                        "INPUT_MAX_TARGETS": "10",
                        "INPUT_MAX_MUTANTS": "8",
                        "INPUT_BUDGET_SECS": "180",
                        "INPUT_REQUIRE_TESTS": "false",
                        "INPUT_HUNK_ONLY": "true",
                        "INPUT_STRICT": "false",
                        "INPUT_TRUST_REPO_CONFIG": "false",
                        "INPUT_WAIVER_FILE": "",
                        "INPUT_PR_AUTHOR": "",
                        "INPUT_AUTO_WAIVE": "false",
                        "INPUT_WAIVER_APPROVERS": "",
                        "INPUT_RECEIPT_OUT": "",
                        "INPUT_SIGNING_KEY_ENV": "REBUT_SIGNING_KEY",
                        "INPUT_COMMENT": "true",
                        "INPUT_ANNOTATIONS": "true",
                    }
                )
                base_env.pop("REBUT_SIGNING_KEY", None)

                # Valid opt-in passes exit 0
                ok_env = dict(base_env, INPUT_AUTO_WAIVE="true", INPUT_WAIVER_APPROVERS="alice,bob")
                r_ok = subprocess.run([bash_bin, "-s"], input=validate_script, env=ok_env, capture_output=True, text=True)
                self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
                self.assertIn("run-auto-waiver=true", gh_out.read_text(encoding="utf-8"))

                # All security / typo violations must fail closed with exit 2
                bad_cases = [
                    ("privileged_trigger_auto_waive", {"EVENT_NAME": "pull_request_target", "INPUT_AUTO_WAIVE": "true"}),
                    ("mutual_excl_waiver_file", {"INPUT_AUTO_WAIVE": "true", "INPUT_WAIVER_FILE": "/tmp/w.json"}),
                    ("mutual_excl_pr_author", {"INPUT_AUTO_WAIVE": "true", "INPUT_PR_AUTHOR": "alice"}),
                    ("typo_strict_bool", {"INPUT_STRICT": "ture"}),
                    ("typo_auto_waive_bool", {"INPUT_AUTO_WAIVE": "enabled"}),
                    ("trailing_comma_approvers", {"INPUT_WAIVER_APPROVERS": "alice,"}),
                    ("ambient_signing_key_with_mutate", {"INPUT_MUTATE_PATHS": "src/**", "REBUT_SIGNING_KEY": "secret"}),
                ]
                for label, overrides in bad_cases:
                    with self.subTest(case=label):
                        env_c = dict(base_env, **overrides)
                        r_bad = subprocess.run([bash_bin, "-s"], input=validate_script, env=env_c, capture_output=True, text=True)
                        self.assertEqual(r_bad.returncode, 2, f"{label} expected exit 2, got {r_bad.returncode}: {r_bad.stdout}")

    def test_hints_placeholder_glob_rejection_html_rejection_and_truncation(self) -> None:
        base_md = "<!-- rebut-pr-gate -->\n## Rebut PR Gate — `FAIL` (v1.0.1)\n"
        # Pass / exit 2 no-op
        self.assertEqual(render_pr_comment.render_enriched_markdown(base_md, {"verdict": "pass", "exit_code": 0, "findings": []}), base_md)
        self.assertEqual(render_pr_comment.render_enriched_markdown(base_md, {"verdict": "error", "exit_code": 2, "findings": []}), base_md)

        # Pure unwaivable -> ZERO hints
        unwaivable_report = {
            "verdict": "fail",
            "exit_code": 1,
            "findings": [
                {"severity": "error", "code": "TEST_TAUTOLOGY_ASSERTION", "file": "tests/a.py"},
                {"severity": "error", "code": "TEST_SWALLOWED_ASSERTION", "file": "tests/b.py"},
                {"severity": "error", "code": "RUNNER_CONFIG_TAMPER", "file": "pytest.ini"},
            ],
        }
        self.assertEqual(render_pr_comment.render_enriched_markdown(base_md, unwaivable_report), base_md)

        # Rejects glob metacharacters (`src/**`, `src/a*.py`), HTML `<!--`, quotes, BiDi, `..`
        mixed_report = {
            "verdict": "fail",
            "exit_code": 1,
            "findings": [
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/my test.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/back```tick.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "src/**"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "src/a?.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/a<!--b.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "../escape.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": 'bad"quote.py'},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/\u2028sep.py"},
                {"severity": "error", "code": "WAIVER_REASON_TOO_SHORT", "file": "rebut-auto-waivers.json"},
                {"severity": "error", "code": "TEST_SWALLOWED_ASSERTION", "file": "tests/hack.py"},
            ],
        }
        out = render_pr_comment.render_enriched_markdown(base_md, mixed_report)
        self.assertIn('reason="<reason>"', out)  # < 12 chars so blind paste fails closed!
        self.assertIn('path="tests/my test.py"', out)
        self.assertIn("````text", out)
        for blocked in ("src/**", "src/a?.py", "a<!--b.py", "../escape.py", 'bad"quote.py', "sep.py"):
            self.assertNotIn(blocked, out)
        self.assertIn("failed validation", out)
        self.assertIn("Unwaivable security/integrity errors are also present", out)

        # Truncation closes an unclosed fence and preserves <= 55,000 bytes
        huge_fenced = "<!-- rebut-pr-gate -->\n```text\n" + ("line of failure output here\n" * 2400) + "```\n"
        r_one = {"verdict": "fail", "exit_code": 1, "findings": [{"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/legacy.py"}]}
        capped = render_pr_comment.render_enriched_markdown(huge_fenced, r_one, max_bytes=55_000)
        self.assertLessEqual(len(capped.encode("utf-8")), 55_000)
        self.assertTrue(capped.startswith("<!-- rebut-pr-gate -->\n"))
        self.assertTrue(capped.rstrip().endswith("</details>"))
        self.assertGreaterEqual(capped.count("```"), 3)

        # CLI main() smoke test
        with tempfile.TemporaryDirectory(prefix="rebut_render_cli_") as td:
            p_md = Path(td) / "in.md"
            p_js = Path(td) / "in.json"
            p_out = Path(td) / "out.md"
            p_md.write_text(base_md, encoding="utf-8")
            p_js.write_text(json.dumps(r_one), encoding="utf-8")
            res = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "render_pr_comment.py"), "--report-md", str(p_md), "--report-json", str(p_js), "--out-md", str(p_out)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("/rebut-waive TEST_FILE_DELETED path=tests/legacy.py", p_out.read_text(encoding="utf-8"))


class TestLiveRebutBinaryE2E(unittest.TestCase):
    def test_end_to_end_auto_waiver_with_real_rebut_pr_gate_and_verify_receipt(self) -> None:
        rebut_bin = _find_rebut_binary()
        with tempfile.TemporaryDirectory(prefix="rebut_aw_e2e_") as td:
            root = Path(td)
            repo = root / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "src" / "__init__.py").write_text("", encoding="utf-8", newline="\n")
            (repo / "src" / "legacy.py").write_text(
                "def compute(x: int) -> int:\n    return x + 1\n",
                encoding="utf-8",
                newline="\n",
            )
            (repo / "tests" / "test_legacy.py").write_text(
                "from src.legacy import compute\n\ndef test_compute():\n    assert compute(2) == 3\n",
                encoding="utf-8",
                newline="\n",
            )
            for cmd in (
                ["git", "init", "-q"],
                ["git", "config", "core.autocrlf", "false"],
                ["git", "config", "commit.gpgsign", "false"],
                ["git", "config", "user.name", "alice"],
                ["git", "config", "user.email", "alice@example.com"],
                ["git", "add", "-A"],
                ["git", "commit", "-q", "-m", "base: legacy module and tests"],
            ):
                subprocess.run(cmd, cwd=repo, check=True)
            base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            (repo / "tests" / "test_legacy.py").unlink()
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "pr: remove legacy test file"], cwd=repo, check=True)
            head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            # 1. Without waiver -> pr-gate fails (exit 1, TEST_FILE_DELETED)
            no_waiver = subprocess.run(
                [rebut_bin, "pr-gate", "--base", base_sha, "--head", head_sha, "--path", str(repo), "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(no_waiver.returncode, 1, no_waiver.stdout + no_waiver.stderr)
            r0 = json.loads(no_waiver.stdout)
            self.assertIn("TEST_FILE_DELETED", {f["code"] for f in r0["findings"]})

            # 2. Blind copy-paste of `<reason>` placeholder MUST fail closed (WAIVER_REASON_TOO_SHORT)
            rev_placeholder = _mk_review(
                776,
                "bob",
                state="APPROVED",
                commit_id=head_sha,
                assoc="COLLABORATOR",
                body='/rebut-waive TEST_FILE_DELETED path=tests/test_legacy.py reason="<reason>"',
            )
            wf_ph, _ = auto_waiver.build_waiver_file([rev_placeholder], head_sha, "alice", auto_waiver.parse_allowlist("bob"))
            assert wf_ph is not None
            ph_file = root / "ph-waivers.json"
            ph_file.write_text(json.dumps(wf_ph, indent=2), encoding="utf-8", newline="\n")
            res_ph = subprocess.run(
                [rebut_bin, "pr-gate", "--base", base_sha, "--head", head_sha, "--path", str(repo), "--waiver-file", str(ph_file), "--pr-author", "alice", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_ph.returncode, 1)
            self.assertIn("WAIVER_REASON_TOO_SHORT", {f["code"] for f in json.loads(res_ph.stdout)["findings"]})

            # 3. Generate keypair & synthesize valid external auto-waiver from bob's fresh unedited APPROVED review
            priv_key = root / "rebut.key.pem"
            pub_key = root / "rebut.pub.pem"
            kg = subprocess.run(
                [rebut_bin, "keygen", "--format", "pem", "--out-private", str(priv_key), "--out-public", str(pub_key)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(kg.returncode, 0, kg.stderr)

            rev_ok = _mk_review(
                777,
                "bob",
                state="APPROVED",
                commit_id=head_sha,
                assoc="COLLABORATOR",
                body='/rebut-waive TEST_FILE_DELETED path=tests/test_legacy.py reason="Reviewed removal of deprecated test suite"',
            )
            wf, _ = auto_waiver.build_waiver_file(
                [rev_ok], head_sha, "alice", allowlist=auto_waiver.parse_allowlist("bob")
            )
            assert wf is not None
            ext_waiver_file = root / "rebut-auto-waivers.json"
            ext_waiver_file.write_text(json.dumps(wf, indent=2), encoding="utf-8", newline="\n")
            receipt_file = root / "receipt.dsse.json"

            with_waiver = subprocess.run(
                [
                    rebut_bin,
                    "pr-gate",
                    "--base",
                    base_sha,
                    "--head",
                    head_sha,
                    "--path",
                    str(repo),
                    "--waiver-file",
                    str(ext_waiver_file),
                    "--pr-author",
                    "alice",
                    "--receipt-out",
                    str(receipt_file),
                    "--signing-key-file",
                    str(priv_key),
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(with_waiver.returncode, 0, with_waiver.stdout + with_waiver.stderr)
            r1 = json.loads(with_waiver.stdout)
            self.assertEqual(r1["verdict"], "pass")
            self.assertEqual(len(r1["waivers_applied"]), 1)
            self.assertEqual(r1["waivers_applied"][0]["approver"], "bob")

            vr_ok = subprocess.run(
                [rebut_bin, "verify-receipt", str(receipt_file), "--pubkey-file", str(pub_key), "--expect-verdict", "pass"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(vr_ok.returncode, 0, vr_ok.stdout + vr_ok.stderr)
            vr_forbid = subprocess.run(
                [rebut_bin, "verify-receipt", str(receipt_file), "--pubkey-file", str(pub_key), "--forbid-waivers"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(vr_forbid.returncode, 1, vr_forbid.stdout + vr_forbid.stderr)

            # 4. Active maintainer requesting unwaivable rule -> Rust waivers.rs fails closed (WAIVER_FORBIDDEN_RULE)
            rev_bad = _mk_review(
                778,
                "bob",
                state="APPROVED",
                commit_id=head_sha,
                assoc="COLLABORATOR",
                body='/rebut-waive TEST_SWALLOWED_ASSERTION path=tests/test_legacy.py reason="Trying to waive forbidden security rule"',
            )
            wf_bad, _ = auto_waiver.build_waiver_file(
                [rev_bad], head_sha, "alice", allowlist=auto_waiver.parse_allowlist("bob")
            )
            assert wf_bad is not None
            bad_file = root / "bad-waivers.json"
            bad_file.write_text(json.dumps(wf_bad, indent=2), encoding="utf-8", newline="\n")
            res_bad = subprocess.run(
                [
                    rebut_bin,
                    "pr-gate",
                    "--base",
                    base_sha,
                    "--head",
                    head_sha,
                    "--path",
                    str(repo),
                    "--waiver-file",
                    str(bad_file),
                    "--pr-author",
                    "alice",
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_bad.returncode, 1)
            r_bad = json.loads(res_bad.stdout)
            self.assertIn("WAIVER_FORBIDDEN_RULE", {f["code"] for f in r_bad["findings"]})


if __name__ == "__main__":
    unittest.main()
