# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

First packaged release.

### Added

- `queryrail.stages` package: the six validation stages (parser, statement, table, column, scope,
  safety) split into one module each, replacing the 1,500-line `validators.py`.
- `python -m queryrail` entry point and a reworked `queryrail check` CLI: `--sql`, `--sql-file`
  (`-` for stdin), `--format json|text`, `--scope KEY=VALUE`, `--version`; exit codes `0` allowed,
  `1` rejected, `2` usage or policy error.
- `GuardrailPolicy.from_file`, `GuardrailPolicy.to_json`, `QueryRail.from_file`, `GuardrailResult.codes`.
- `GuardrailPolicy.allowed_schemas` to allow schema-qualified table names explicitly.
- `SafetyPolicy.max_sql_length` (default 20,000 characters).
- `ColumnRule.allow_non_literal` opt-out for value rules (see Changed).
- New violation codes: `SQL_TOO_LONG`, `NESTED_STATEMENT_FORBIDDEN`, `UNAUTHORIZED_SCHEMA`,
  `NON_LITERAL_VALUE`, `INSERT_SCOPE_UNVERIFIABLE`, `UPSERT_SCOPE_REQUIRED`,
  `UPSERT_SCOPE_UNENFORCEABLE`, `INTERNAL_ERROR`, `QUERY_TOO_COMPLEX`.
- Eager policy validation: invalid regexes, inverted min/max bounds, negative lengths, unknown
  dialects and non-positive limits now fail when the policy is built, not at query time.
- Packaging: PEP 621 metadata, `py.typed` (PEP 561), MIT `LICENSE`, `MANIFEST.in`, optional
  `test` / `dev` extras.
- Tooling: ruff, mypy (strict), pre-commit, GitHub Actions CI (lint, Python 3.10-3.15 test matrix
  against the highest and lowest supported sqlglot, build check) and a tag-triggered release
  workflow using PyPI trusted publishing.
- Test suite grown from 20 to ~440 tests, including security regressions, a CLI suite, a
  per-dialect suite and a check that `examples/` keep working.
- `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `examples/policy.json`.

### Changed

- **Value rules are literal-only by default.** A `ColumnRule` that constrains values
  (`allowed_values`, `min_value`, `max_value`, `max_length`, `regex`, `disallow_null`) now rejects
  non-literal right-hand sides such as `SET status = other_col`, `CASE`, `||` or `lower('X')` with
  `NON_LITERAL_VALUE`. Set `allow_non_literal=True` to opt out per column.
- **Upserts need a tenant-scoped `WHERE`.** `INSERT ... ON CONFLICT DO UPDATE` is rejected unless
  its `WHERE` pins the existing row to the scope (`UPSERT_SCOPE_REQUIRED`); in `enforce` mode the
  predicate is injected. MySQL `ON DUPLICATE KEY UPDATE` cannot carry a `WHERE` and is rejected
  (`UPSERT_SCOPE_UNENFORCEABLE`).
- `INSERT ... SELECT` is validated like any other write: projections are checked against column
  rules, and the scope column is verified (or injected in `enforce` mode).
- `NATURAL`, `SEMI` and `ANTI` joins must now be listed in `allowed_join_types` explicitly.
- `auto_limit` now injects a `LIMIT` even when `require_limit` is `False`, so
  `scoped_crud_policy` behaves as documented.
- Unknown keys in policy dictionaries / JSON now raise `ValueError` instead of being ignored.
- `DEFAULT_BLOCKED_FUNCTIONS` extended (`GENERATE_SERIES`, `PG_SLEEP_FOR`, `PG_SLEEP_UNTIL`,
  `SET_CONFIG`, advisory locks, `LO_*`, `OPENROWSET`, `UTL_HTTP`, `LOAD_EXTENSION`, `GET_LOCK`, ...).
- `ast_utils.extract_literal_value` understands exponent numbers and value-preserving casts
  (`'x'::text`, `5::int`).
- `GuardrailPolicy.from_json` accepts JSON text or a path; a string is only read as a file when it
  is not JSON-shaped and the file exists.
- Minimum supported sqlglot is `26.1.0` (earlier releases cannot parse `ON CONFLICT ... DO UPDATE ... WHERE`).
- `SQLGuardrail` remains available as an alias of `QueryRail`.

### Fixed

Security fixes (each has a regression test):

- Data-modifying CTEs (`WITH d AS (DELETE ...) SELECT ...`) bypassed the statement allowlist.
- Schema- or catalog-qualified names (`evil.orders`) were treated as the allowlisted `orders`.
- `FETCH FIRST n ROWS ONLY` bypassed `max_limit`; top-level `UNION` limits were not checked.
- `INSERT ... SELECT` could forge the tenant column.
- `ON CONFLICT DO UPDATE` could overwrite another tenant's row.
- Non-literal values skipped `ColumnRule` checks (see Changed).
- `generate_series` evaded the function blocklist because sqlglot renames it.
- A top-level `UNION` or an `INSERT ... SELECT` body was counted as a nested subquery, so depth
  limits fired on legitimate queries and were mis-measured on others.

Robustness fixes:

- Tokenizer errors (e.g. an unterminated string) and non-string input crashed `validate()`; they now
  produce `PARSE_ERROR` / `INVALID_SQL_TYPE` results. Unexpected internal errors reject the query
  (`INTERNAL_ERROR`) instead of propagating.
- A column named `comment` was rejected as an SQL comment.
- CLI `--policy` treated paths without a `.json` suffix as raw JSON.
- Compatibility with sqlglot 30 (`from` → `from_`, `Expression` → `Expr`).

### Removed

- `queryrail.validators` (replaced by `queryrail.stages`). It was an internal module; the public API
  (`QueryRail`, policies, presets) is unchanged.
