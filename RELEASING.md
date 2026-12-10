# Releasing QueryRail

QueryRail is released **manually** from a local checkout (no GitHub Actions automation is used).

## Prerequisites

1. Activate the development environment with build and upload tools:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```

2. Configure your PyPI API token in `~/.pypirc` (lock permissions with `chmod 600 ~/.pypirc`):

   ```ini
   [distutils]
   index-servers =
       pypi

   [pypi]
   username = __token__
   password = pypi-YOUR_TOKEN_HERE
   ```

   *(Alternatively, omit `~/.pypirc` and pass `-u __token__` when running `twine upload` to paste the token interactively.)*

---

## Release Checklist

### 1. Run all local checks

Make sure lint, formatting, strict type checks, tests, and coverage all pass:

```bash
ruff check .
ruff format --check .
mypy
pytest --cov --cov-fail-under=90
```

### 2. Bump version & update changelog

1. Update `__version__` in `src/queryrail/__init__.py` (for example `"0.1.0"` -> `"0.1.1"` or `"0.2.0"`). PyPI never allows re-uploading an already published version.
2. Add a release entry with the date in `CHANGELOG.md`.

### 3. Clean build & verify distributions

Clear out any older artifacts so you never upload stale versions, then build and validate:

```bash
rm -rf dist build src/*.egg-info
python -m build
twine check --strict dist/*
```

*(Optional)* Smoke-test the built wheel in a fresh temporary virtualenv:

```bash
python -m venv /tmp/queryrail-smoke
/tmp/queryrail-smoke/bin/pip install dist/*.whl
/tmp/queryrail-smoke/bin/queryrail --version
rm -rf /tmp/queryrail-smoke
```

### 4. Upload to PyPI

*(Optional dry-run on TestPyPI first)*:

```bash
twine upload --repository testpypi -u __token__ dist/*
```

Upload to live PyPI:

```bash
twine upload dist/*
```

### 5. Commit, tag, and push to GitHub

```bash
git add -A
git commit -m "Release vX.Y.Z"
git tag vX.Y.Z
git push origin main --tags
```

### 6. Verify live installation

```bash
pip install --upgrade queryrail
queryrail --version
```
