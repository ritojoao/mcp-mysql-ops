## What and why

## Checklist

- [ ] Stays read-only: no free-form SQL, no writes, guard in `db.py` untouched or strengthened
- [ ] Tests added or updated; `ruff check`, `ruff format --check`, `mypy src` and pytest pass
- [ ] Docs updated (`docs/tools.md`, `docs/output-shapes.md`) if a tool changed
- [ ] `CHANGELOG.md` entry under `[Unreleased]`
- [ ] Version-specific behaviour gated for MySQL 5.7 / 8.0 / 8.4 and MariaDB
