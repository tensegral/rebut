#!/usr/bin/env python3
"""Thin CLI wrapper -> `rebut doctor`."""
import argparse
import json
import sys
from _rust_bridge import run_rebut


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Code/Spec/Skill/Test graph drift, conflicts, or migrate/archive orphan symbols via Rebut CLI"
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="audit",
        choices=["audit", "migrate", "archive"],
        help="Doctor subcommand (default: audit)",
    )
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--schema", action="store_true")
    args, unknown = parser.parse_known_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "doctor",
                    "engine": "rebut",
                    "args": [
                        "audit|migrate|archive",
                        "--fix",
                        "--container",
                        "--from",
                        "--to",
                        "--target",
                        "--reason",
                        "--path",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    cmd = ["doctor"]
    if args.container:
        cmd.append("--container")
    cmd.extend([args.action, *unknown])
    return run_rebut(cmd)


if __name__ == "__main__":
    sys.exit(main())
