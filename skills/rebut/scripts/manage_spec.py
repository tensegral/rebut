#!/usr/bin/env python3
"""Thin CLI wrapper -> `rebut spec`."""
import argparse
import json
import sys
from _rust_bridge import run_rebut


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Manage 8-field specs, snapshots, and search via Rebut CLI"
    )
    parser.add_argument(
        "action",
        nargs="?",
        choices=["show", "search", "history", "diff", "upsert", "bootstrap", "validate"],
        help="Spec action to execute",
    )
    parser.add_argument("--schema", action="store_true")
    args, unknown = parser.parse_known_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "manage_spec",
                    "engine": "rebut",
                    "args": [
                        "show|search|history|diff|upsert|bootstrap|validate",
                        "--file",
                        "--symbol",
                        "--rev",
                        "--from",
                        "--to",
                        "--allow-breaking",
                        "--reason",
                        "--path",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    if not args.action:
        parser.error("action is required unless --schema is specified")

    return run_rebut(["spec", args.action, *unknown])


if __name__ == "__main__":
    sys.exit(main())
