# Contributing to QueryRail

Thanks for helping make QueryRail safer and better. Bug reports, test cases that expose a bypass,
and pull requests are all welcome.

> **Found a security problem?** Please do not open a public issue. See [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone <your fork>
cd queryrail
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install          # optional: run linters on every commit
```

Python 3.10 or newer is required.

## Everyday commands

| Task                | Command                                   |
| ------------------- | ----------------------------------------- |
| Run the tests       | `pytest`                                  |
| Tests with coverage | `pytest --cov`                            |
| Lint                | `ruff check .`                            |
| Format              | `ruff format .`                           |
| Type-check          | `mypy`                                    |
| Build + check       | `python -m build && twine check --strict dist/*` |

CI runs all of the above on Python 3.10-3.15, against both the newest sqlglot and the oldest one
QueryRail supports (`pip install -e ".[test]" "sqlglot==26.1.0"` reproduces the latter). Warnings
are turned into errors in the test suite, so a new sqlglot deprecation shows up as a failure.

## Project layout

```text
src/queryrail/
  engine.py        QueryRail: runs the pipeline, fails closed
  models.py        Policies, results, violations (dataclasses, JSON round-trip)
  presets.py       strict_read_only_policy / scoped_crud_policy
  ast_utils.py     Shared AST helpers (literals, depth, function names, ...)
  cli.py           `queryrail check`
  stages/          One module per pipeline stage: parse, statement, tables, columns, scope, safety
tests/             pytest suite (see tests/conftest.py for helpers)
examples/          Runnable demo and a sample JSON policy (both covered by tests)
```

## Guidelines

- **Fail closed.** If a construct cannot be verified, reject it with a specific violation code
  rather than letting it through.
- **Every security fix needs a regression test** that fails on the old behavior. Put bypass
  attempts in `tests/test_security_regressions.py`.
- **Violation codes are API.** Do not rename existing ones; add new ones and list them in the
  README's reference table and the changelog.
- **Keep sqlglot differences contained.** AST shapes change between sqlglot releases. Handle both
  spellings in the stage code and run the test matrix before relying on a new node type.
- Style is enforced by ruff and mypy (strict). Public functions and classes need type hints and a
  docstring.
- Update `CHANGELOG.md` under an "Unreleased" heading (add one above the latest release) for user-visible changes.

## Pull requests

1. Fork and create a topic branch.
2. Make the change with tests; run `ruff check .`, `ruff format --check .`, `mypy` and `pytest`.
3. Describe *what* changed and *why*, and note any behavior change that could make a previously
   allowed query rejected (or, worse, the reverse).

## Releasing (maintainers)

1. Bump `__version__` in `src/queryrail/__init__.py` and move the changelog entries under the new version.
2. Tag the commit `vX.Y.Z` and push the tag. The `release` workflow builds the distributions and
   publishes them to PyPI through trusted publishing.
