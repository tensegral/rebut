#!/usr/bin/env python3
"""
Comprehensive Unit, Adversarial, HTTP-Mock, Rust-Parity, and Live-Binary E2E Tests
for Wave 2 GitHub Maker-Checker Auto-Waiver (`.github/scripts/auto_waiver.py` and
`.github/scripts/render_pr_comment.py`).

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


def _mk_review(
    rid: int,
    login: str,
    state: str = "APPROVED",
    commit_id: str = HEAD_SHA,
    assoc: str = "OWNER",
    body: str = "",
    submitted_at: str | None = "2026-12-31T10:00:00Z",
    user_type: str = "User",
) -> dict[str, Any]:
    return {
        "id": rid,
        "user": {"login": login, "type": user_type},
        "state": state,
        "commit_id": commit_id,
        "author_association": assoc,
        "body": body,
        "submitted_at": submitted_at,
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
        for bad in (",", "alice,,bob", "alice,", ",alice", "-lead", "trail-", "bad--user", "bot[bot]", "bad user"):
            with self.subTest(bad=bad):
                with self.assertRaises(auto_waiver.AutoWaiverError):
                    auto_waiver.parse_allowlist(bad)

    def test_api_url_validation(self) -> None:
        self.assertEqual(auto_waiver.validate_api_url("https://api.github.com/"), "https://api.github.com")
        self.assertEqual(auto_waiver.validate_api_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")
        with self.assertRaises(auto_waiver.AutoWaiverError):
            auto_waiver.validate_api_url("http://evil.example.com")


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
            # User bob approves, then requests changes -> REVOKED
            _mk_review(10, "bob", state="APPROVED", submitted_at="2026-12-31T10:00:00Z", body=body),
            _mk_review(11, "bob", state="CHANGES_REQUESTED", submitted_at="2026-12-31T10:05:00Z", body="Wait"),
            # User carol's review was dismissed -> REVOKED
            _mk_review(20, "carol", state="DISMISSED", submitted_at="2026-12-31T10:01:00Z", body=body),
            # User dave approves with directive, then posts a COMMENTED review -> REMAINS ACTIVE
            _mk_review(30, "dave", state="APPROVED", submitted_at="2026-12-31T10:02:00Z", body=body),
            _mk_review(31, "dave", state="COMMENTED", submitted_at="2026-12-31T10:06:00Z", body="Looks good"),
            # User erin approves with directive, then re-approves plain LGTM -> SUPERSEDED (0 directives)
            _mk_review(40, "erin", state="APPROVED", submitted_at="2026-12-31T10:03:00Z", body=body),
            _mk_review(41, "erin", state="APPROVED", submitted_at="2026-12-31T10:07:00Z", body="LGTM"),
            # PENDING review with submitted_at: None and deleted user: None -> MUST NOT CRASH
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

    def test_ignores_fences_indented_blockquotes_and_html_comments(self) -> None:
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
                '> /rebut-waive TEST_FILE_DELETED path=tests/quoted.py reason="markdown blockquote"',
                '<!-- /rebut-waive TEST_FILE_DELETED path=tests/comment1.py reason="inline html comment" -->',
                "<!--",
                '/rebut-waive TEST_FILE_DELETED path=tests/comment2.py reason="multiline html comment"',
                "-->",
                '/rebut-waive TEST_FILE_DELETED path=tests/real.py reason="Actual approved waiver line"',
            ]
        )
        got = auto_waiver.parse_waive_directives(body)
        self.assertEqual(got, [("TEST_FILE_DELETED", "tests/real.py", "Actual approved waiver line")])

    def test_active_maintainer_malformed_directive_passes_through_fail_closed(self) -> None:
        body = (
            '/rebut-waive TEST_SWALLOWED_ASSERTION path=tests/a.py reason="forbidden rule test"\n'
            '/rebut-waive TEST_FILE_DELETED path=tests/b.py reason="unclosed quote\n'
        )
        got = auto_waiver.parse_waive_directives(body)
        self.assertEqual(got[0], ("TEST_SWALLOWED_ASSERTION", "tests/a.py", "forbidden rule test"))
        self.assertEqual(got[1], ("TEST_FILE_DELETED", "tests/b.py", ""))

    def test_max_directives_cap_and_rfc3339_expiry(self) -> None:
        now = datetime(2026, 12, 31, 12, 30, 45, tzinfo=timezone.utc)
        ok_body = '/rebut-waive TEST_FILE_DELETED path=tests/a.py reason="Valid reason over twelve chars"'
        wf, _ = auto_waiver.build_waiver_file([_mk_review(1, "owner1", body=ok_body)], HEAD_SHA, "alice", None, now_utc=now)
        assert wf is not None
        self.assertEqual(wf["waivers"][0]["expires_utc"], "2027-01-01T12:30:45Z")

        too_many = "\n".join(
            f'/rebut-waive TEST_FILE_DELETED path=tests/f{i}.py reason="Valid reason number {i:02d}"'
            for i in range(auto_waiver.MAX_DIRECTIVES + 1)
        )
        with self.assertRaises(auto_waiver.AutoWaiverError):
            auto_waiver.build_waiver_file([_mk_review(1, "owner1", body=too_many)], HEAD_SHA, "alice", None, now_utc=now)


class TestLiveHttpMockServer(unittest.TestCase):
    def _run_cli_with_server(
        self,
        pr_payload: dict[str, Any],
        pages: dict[int, tuple[int, Any, str]],
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/repos/org/repo/pulls/42":
                    status, body, link = 200, pr_payload, ""
                elif self.path.startswith("/repos/org/repo/pulls/42/reviews"):
                    m = re.search(r"(?:^|[?&])page=(\d+)", self.path)
                    page = int(m.group(1)) if m else 1
                    status, body, link = pages.get(page, (200, [], ""))
                else:
                    status, body, link = 404, {"message": "not found"}, ""
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                if link:
                    self.send_header("Link", link)
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        td = Path(tempfile.mkdtemp(prefix="rebut_aw_http_"))
        self.addCleanup(lambda: shutil.rmtree(td, ignore_errors=True))
        out_waiver = td / "rebut-auto-waivers.json"
        out_err = td / "err.md"
        env = dict(os.environ)
        env.update(
            {
                "GH_TOKEN": "test-token",
                "GH_API_URL": f"http://127.0.0.1:{port}",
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

    def test_http_paginated_happy_path(self) -> None:
        pr = {"state": "open", "head": {"sha": HEAD_SHA}}
        body = '/rebut-waive TEST_FILE_DELETED path=tests/old.py reason="Legacy auth removed in RFC-42"'
        pages = {
            1: (200, [_mk_review(1, "bob", body="LGTM")], '<http://127.0.0.1/p2>; rel="next"'),
            2: (200, [_mk_review(2, "owner1", assoc="OWNER", body=body)], ""),
        }
        proc, out_w, _ = self._run_cli_with_server(pr, pages)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(out_w.is_file())
        data = json.loads(out_w.read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["waivers"][0]["approver"], "owner1")

    def test_http_stale_live_sha_closed_pr_403_and_pagination_cap_fail_closed(self) -> None:
        # Stale live SHA
        proc, out_w, out_err = self._run_cli_with_server({"state": "open", "head": {"sha": OLD_SHA}}, {})
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(out_w.exists())
        self.assertTrue(out_err.is_file())

        # Closed PR
        proc2, _, _ = self._run_cli_with_server({"state": "closed", "head": {"sha": HEAD_SHA}}, {})
        self.assertEqual(proc2.returncode, 2)

        # HTTP 403
        proc3, _, _ = self._run_cli_with_server({"state": "open", "head": {"sha": HEAD_SHA}}, {1: (403, {"message": "forbidden"}, "")})
        self.assertEqual(proc3.returncode, 2)

        # Pagination > 10 pages
        ten_pages = {p: (200, [], f'<http://127.0.0.1/p{p + 1}>; rel="next"') for p in range(1, 11)}
        proc4, _, _ = self._run_cli_with_server({"state": "open", "head": {"sha": HEAD_SHA}}, ten_pages)
        self.assertEqual(proc4.returncode, 2)

        # Missing GH_TOKEN
        proc5, _, _ = self._run_cli_with_server({"state": "open", "head": {"sha": HEAD_SHA}}, {}, extra_env={"GH_TOKEN": ""})
        self.assertEqual(proc5.returncode, 2)


class TestRenderPrCommentAndRustParity(unittest.TestCase):
    def test_rust_to_python_unwaivable_rule_parity_non_vacuous(self) -> None:
        rs_src = WAIVER_RULES_RS.read_text(encoding="utf-8")
        m_fn = re.search(
            r"pub fn is_unwaivable_security_rule\(rule: &str\) -> bool \{(.*?)\n\}",
            rs_src,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(m_fn, "Failed to locate is_unwaivable_security_rule in waiver_rules.rs")
        fn_body = m_fn.group(1)  # type: ignore[union-attr]
        rust_prefixes = set(re.findall(r'up\.starts_with\("([^"]+)"\)', fn_body))
        m_matches = re.search(r"matches!\(\s*up\.as_str\(\),(.*?)\)", fn_body, flags=re.DOTALL)
        self.assertIsNotNone(m_matches, "Failed to parse matches!(up.as_str(), ...) block")
        rust_exact = set(re.findall(r'"([A-Z0-9_]+)"', m_matches.group(1)))  # type: ignore[union-attr]

        # Non-vacuous guards so broken regexes can never silently pass
        self.assertGreaterEqual(len(rust_prefixes), 4)
        self.assertGreaterEqual(len(rust_exact), 16)
        self.assertEqual(set(render_pr_comment.UNWAIVABLE_PREFIXES), rust_prefixes)
        self.assertEqual(set(render_pr_comment.UNWAIVABLE_EXACT_CODES), rust_exact)

    def test_action_yml_yaml_validity_and_token_isolation(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        # Never allow unindented heredoc delimiters that break GitHub Action YAML parsing
        self.assertNotIn("\nEOF\n", action_text)
        self.assertIn("auto-waive-from-reviews:", action_text)
        self.assertIn("waiver-approvers:", action_text)
        # Ensure `gate` step env block never receives GH_TOKEN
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
            return
        parsed = yaml.safe_load(action_text)
        self.assertIsInstance(parsed, dict)
        self.assertIn("auto-waive-from-reviews", parsed["inputs"])
        self.assertIn("waiver-approvers", parsed["inputs"])
        self.assertEqual(len(parsed["runs"]["steps"]), 6)

        bash_bin = shutil.which("bash")
        if os.name == "nt" and bash_bin and "system32" in bash_bin.lower():
            git_bash = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
            bash_bin = str(git_bash) if git_bash.is_file() else None
        for step in parsed["runs"]["steps"]:
            run_body = step.get("run") or ""
            # Never embed GitHub Actions `${{ ... }}` expressions directly inside `run:` shell code.
            self.assertNotIn("${{", run_body, f"Step {step.get('name')!r} embeds raw Actions expression in run:")
            if bash_bin and run_body:
                res = subprocess.run([bash_bin, "-n"], input=run_body.replace("\r\n", "\n"), capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"bash -n failed on step {step.get('name')!r}: {res.stderr}")

    def test_hints_waivable_vs_unwaivable_and_sanitization(self) -> None:
        base_md = "<!-- rebut-pr-gate -->\n## Rebut PR Gate — `FAIL` (v1.0.0)\n"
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

        # Mixed waivable + unwaivable + tricky paths
        mixed_report = {
            "verdict": "fail",
            "exit_code": 1,
            "findings": [
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/my test.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/back```tick.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "../escape.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": 'bad"quote.py'},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/\u202ebidi.py"},
                {"severity": "error", "code": "TEST_FILE_DELETED", "file": "."},
                {"severity": "error", "code": "TEST_SWALLOWED_ASSERTION", "file": "tests/hack.py"},
            ],
        }
        out = render_pr_comment.render_enriched_markdown(base_md, mixed_report)
        self.assertIn("<details>", out)
        self.assertIn("</details>", out)
        self.assertIn('path="tests/my test.py"', out)
        self.assertIn("````text", out)  # dynamic 4-backtick fence for 3-backtick filename
        self.assertNotIn("../escape.py", out)
        self.assertNotIn('bad"quote.py', out)
        self.assertNotIn("TEST_SWALLOWED_ASSERTION", out)
        self.assertIn("Unwaivable security/integrity errors are also present", out)

    def test_55000_byte_cap_preserves_marker_and_details_tags(self) -> None:
        huge_md = "<!-- rebut-pr-gate -->\n" + ("| `error` | `SURVIVING_MUTANT` | `src/a.py` | msg |\n" * 1200)
        report = {
            "verdict": "fail",
            "exit_code": 1,
            "findings": [{"severity": "error", "code": "TEST_FILE_DELETED", "file": "tests/legacy.py"}],
        }
        out = render_pr_comment.render_enriched_markdown(huge_md, report, max_bytes=55_000)
        self.assertLessEqual(len(out.encode("utf-8")), 55_000)
        self.assertTrue(out.startswith("<!-- rebut-pr-gate -->\n"))
        self.assertIn("<details>\n<summary>Need a Maker–Checker Waiver?</summary>", out)
        self.assertTrue(out.rstrip().endswith("</details>"))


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
                ["git", "config", "user.name", "alice"],
                ["git", "config", "user.email", "alice@example.com"],
                ["git", "add", "-A"],
                ["git", "commit", "-q", "-m", "base: legacy module and tests"],
            ):
                subprocess.run(cmd, cwd=repo, check=True)
            base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            # PR commit by alice deletes tests/test_legacy.py while keeping src/legacy.py intact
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

            # 2. Generate keypair & synthesize external auto-waiver from bob's APPROVED review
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

            # 3. With synthesized external waiver -> pr-gate PASSES (exit 0) and seals DSSE receipt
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

            # 4. Offline verify-receipt PASSES normally and REJECTS with --forbid-waivers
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

            # 5. Active maintainer requesting unwaivable rule -> Rust waivers.rs fails closed (WAIVER_FORBIDDEN_RULE)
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
