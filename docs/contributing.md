# Contributing

## Setup

```powershell
python -m pip install -e ".[dev,docs]"
```

## Checks

Run checks before opening a pull request:

```powershell
python -m pytest --cov=skillforge --cov-report=term-missing
python -m mypy src
python -m build
mkdocs build --strict
```

CI runs the full suite on Python 3.11, 3.12, and 3.13 on Ubuntu, with smoke tests on Windows and macOS using Python 3.12.

Keep changes focused. Add tests for behavior changes. Keep MCP stdout reserved for protocol traffic.
