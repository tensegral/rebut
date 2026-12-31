#!/usr/bin/env python3
"""Thin CLI wrapper -> `rebut check-code` (supports `--files` or diff-hunk scoped `--base`)."""
import argparse
import json
import sys
from _rust_bridge import run_rebut


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run static code guard (<50ms) via Rebut CLI",
        allow_abbrev=False,
    )
    parser.add_argument("--files", nargs="+", default=None)
    parser.add_argument("--base", default=None, help="Git base ref for hunk-scoped read-only check")
    parser.add_argument("--head", default="HEAD", help="Git head ref when --base is set")
    parser.add_argument("--path", "--repo", dest="path", default=".")
    parser.add_argument("--strict", "--fail-on-error", dest="strict", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--schema", action="store_true")
    args = parser.parse_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "check_code",
                    "engine": "rebut",
                    "args": [
                        "--files",
                        "--base",
                        "--head",
                        "--path",
                        "--strict",
                        "--fail-on-error",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    if not args.files and not args.base:
        parser.error("either --files or --base is required unless --schema is specified")

    cmd = ["check-code", "--path", args.path]
    if args.base:
        cmd.extend(["--base", args.base, "--head", args.head])
    if args.files:
        cmd.extend(["--files", ",".join(args.files)])
    if args.strict:
        cmd.append("--strict")
    if args.json:
        cmd.append("--json")
    return run_rebut(cmd)


if __name__ == "__main__":
    sys.exit(main())
