# Contributing

Thanks for helping. Bug reports, results from MySQL/MariaDB versions or managed platforms we have not
covered, docs fixes and pull requests are all welcome.

## Rules that every change must keep

This project's promise is that it cannot change a database. A pull request that weakens it will not be merged.

- No tool accepts free-form SQL from the caller.
- Every statement goes through the guard in `src/mcp_mysql_ops/db.py` (allow-list, read-only session).
- No `KILL`, DDL, `SET GLOBAL`, or any write. Fixes are returned as text for a human operator.
- SQL text in output is redacted unless the operator turns that off.
- A missing privilege or feature degrades one section (`available: false` with a reason); it never raises.

## Development loop

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked
uv run python -I -m pytest -q -m "not slow"          # fast path, about 20 s
uv run ruff check . && uv run ruff format --check . && uv run mypy src
```

Integration tests need a live server and are skipped without `MYSQL_TEST_HOST`. To run them against a
throwaway container (see the footprint notes in the README):

```bash
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 PULL_OK=1 scripts/test-docker.sh
```

CI runs the suite on MySQL 5.7, 8.0, 8.4 and MariaDB 10.6, 11.4, 11.8. Gate version-specific behaviour on the
server version rather than assuming the newest one.

## Pull requests

1. Open an issue first for anything bigger than a small fix.
2. Add or update tests. A new tool also needs:
   - a row in the tool table of `README.md` and of `docs/tools.md`;
   - an entry in `CAPS` (`tests/test_output_bounds.py`) if it takes a row limit, else a reason in `UNBOUNDED_OK`
     (`tests/test_tool_contract.py`);
   - a regenerated `docs/output-shapes.md`: run `uv run python -I scripts/gen_output_shapes.py`. Do not edit that
     file by hand.
3. Add a line under `[Unreleased]` in `CHANGELOG.md`.
4. Keep commits focused and the message in the imperative (`fix: ...`, `feat: ...`, `docs: ...`).

Security problems: do not open a public issue, follow [SECURITY.md](SECURITY.md).
