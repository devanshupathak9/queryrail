"""Command-line interface: ``queryrail check --policy policy.json --sql "SELECT ..."``."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections.abc import Sequence
from typing import Any

from queryrail import __version__
from queryrail.engine import QueryRail

EXIT_ALLOWED = 0
EXIT_REJECTED = 1
EXIT_ERROR = 2


def _parse_scope_items(items: Sequence[str]) -> dict[str, Any]:
    """Parse ``key=value`` pairs; integer-looking values (``42``, ``-7``) become ``int``."""
    scope: dict[str, Any] = {}
    for item in items:
        key, sep, raw_val = item.partition("=")
        if not sep or not key.strip():
            raise ValueError(f"Invalid scope '{item}'. Expected key=value.")
        val: Any = raw_val
        with contextlib.suppress(ValueError):
            val = int(raw_val)
        scope[key.strip()] = val
    return scope


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="queryrail",
        description="Validate LLM-generated SQL against an AST guardrail policy.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser(
        "check",
        help="Validate a SQL query against a JSON policy file.",
        description=(
            "Validate a SQL query. Exit status: 0 = allowed, 1 = rejected, 2 = usage or policy error."
        ),
    )
    check.add_argument("--policy", required=True, help="Path to a JSON policy file.")
    source = check.add_mutually_exclusive_group()
    source.add_argument("--sql", help="SQL query string to validate.")
    source.add_argument("--sql-file", help="Read the SQL query from this file ('-' for stdin).")
    check.add_argument(
        "--scope",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Runtime scope value (repeatable), e.g. --scope tenant_id=42.",
    )
    check.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Output format (default: json).",
    )
    return parser


def _read_sql(args: argparse.Namespace) -> str:
    if args.sql is not None:
        return str(args.sql)
    if args.sql_file is not None and args.sql_file != "-":
        with open(args.sql_file, encoding="utf-8") as handle:
            return handle.read()
    if args.sql_file == "-" or not sys.stdin.isatty():
        return sys.stdin.read()
    raise ValueError("No SQL given: pass --sql, --sql-file, or pipe the query on stdin.")


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``queryrail`` console script."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        guard = QueryRail.from_file(args.policy)
        scope = _parse_scope_items(args.scope)
        sql = _read_sql(args)
    except (OSError, ValueError) as exc:  # includes json.JSONDecodeError
        print(f"queryrail: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    result = guard.validate(sql, scope=scope)
    if args.format == "text":
        print(result.summary())
    else:
        print(json.dumps(result.to_dict(), indent=2))
    return EXIT_ALLOWED if result.allowed else EXIT_REJECTED


if __name__ == "__main__":
    sys.exit(main())
