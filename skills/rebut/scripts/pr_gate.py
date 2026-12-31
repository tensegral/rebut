#!/usr/bin/env python3
"""Thin CLI wrapper -> `rebut pr-gate` (Day-1 Zero-Config PR Gate + opt-in Layer-2 mutation)."""
import argparse
import json
import sys
from _rust_bridge import run_rebut


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Rebut Day-1 Zero-Config PR Gate via Rebut CLI",
        allow_abbrev=False,
    )
    parser.add_argument("--base", default=None, help="Base git ref or commit SHA")
    parser.add_argument("--head", default="HEAD", help="Head git ref or commit SHA")
    parser.add_argument("--path", "--repo", dest="path", default=".")
    parser.add_argument(
        "--mutate-paths",
        nargs="+",
        default=None,
        help="Optional glob(s) enabling Layer-2 mutation testing on changed functions",
    )
    parser.add_argument("--max-targets", type=int, default=10)
    parser.add_argument("--max-mutants", type=int, default=8)
    parser.add_argument("--mutation-budget-secs", type=int, default=180)
    parser.add_argument("--require-tests", action="store_true")
    parser.add_argument("--hunk-only", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--trust-repo-config", action="store_true")
    parser.add_argument("--waiver-file", default=None)
    parser.add_argument("--pr-author", default=None)
    parser.add_argument("--out-json", default=None)
    parser.add_argument("--out-markdown", default=None)
    parser.add_argument("--github-annotations", action="store_true")
    parser.add_argument("--receipt-out", default=None)
    parser.add_argument("--signing-key-env", default="REBUT_SIGNING_KEY")
    parser.add_argument("--signing-key-file", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--schema", action="store_true")
    args = parser.parse_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "pr_gate",
                    "engine": "rebut",
                    "args": [
                        "--base",
                        "--head",
                        "--path",
                        "--mutate-paths",
                        "--max-targets",
                        "--max-mutants",
                        "--mutation-budget-secs",
                        "--require-tests",
                        "--hunk-only",
                        "--strict",
                        "--trust-repo-config",
                        "--waiver-file",
                        "--pr-author",
                        "--out-json",
                        "--out-markdown",
                        "--github-annotations",
                        "--receipt-out",
                        "--signing-key-env",
                        "--signing-key-file",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    if not args.base:
        parser.error("--base is required unless --schema is specified")

    cmd = [
        "pr-gate",
        "--base",
        args.base,
        "--head",
        args.head,
        "--path",
        args.path,
        "--max-targets",
        str(args.max_targets),
        "--max-mutants",
        str(args.max_mutants),
        "--mutation-budget-secs",
        str(args.mutation_budget_secs),
    ]
    if args.mutate_paths:
        cmd.extend(["--mutate-paths", ",".join(args.mutate_paths)])
    if args.require_tests:
        cmd.append("--require-tests")
    if args.hunk_only:
        cmd.append("--hunk-only")
    if args.strict:
        cmd.append("--strict")
    if args.trust_repo_config:
        cmd.append("--trust-repo-config")
    if args.waiver_file is not None:
        cmd.extend(["--waiver-file", args.waiver_file])
    if args.pr_author is not None:
        cmd.extend(["--pr-author", args.pr_author])
    if args.out_json:
        cmd.extend(["--out-json", args.out_json])
    if args.out_markdown:
        cmd.extend(["--out-markdown", args.out_markdown])
    if args.github_annotations:
        cmd.append("--github-annotations")
    if args.receipt_out:
        cmd.extend(["--receipt-out", args.receipt_out])
        if args.signing_key_env:
            cmd.extend(["--signing-key-env", args.signing_key_env])
    if args.signing_key_file:
        cmd.extend(["--signing-key-file", args.signing_key_file])
    if args.json:
        cmd.append("--json")
    return run_rebut(cmd)


if __name__ == "__main__":
    sys.exit(main())
