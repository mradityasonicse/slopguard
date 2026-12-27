# Contributing to SlopGuard

Contributions that improve supply-chain detection accuracy, ecosystem coverage, static safety, documentation, or benchmarks are welcome.

## Local Setup

SlopGuard uses [`uv`](https://docs.astral.sh/uv/) and Python 3.11+:

```bash
uv sync --extra dev
uv run ruff check src tests
uv run pytest -v
```

## Security & Safety Requirements

- **Never execute target package code.** Inspect source archives and setup scripts strictly via bounded static parsing (`ast.parse()` / JSON parsing).
- **Keep dependencies minimal** and update `uv.lock` when changing `pyproject.toml`.
- **Add regression tests** for every new parser, risk signal, or edge case.
- Report security vulnerabilities privately according to [SECURITY.md](SECURITY.md).

## Pull Request Checklist

- [ ] `uv run ruff check src tests` passes cleanly.
- [ ] `uv run pytest -v` passes cleanly.
- [ ] New detection signals explain their rationale and false-positive trade-offs.
- [ ] Documentation is updated for any CLI, policy, or API changes.
