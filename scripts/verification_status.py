#!/usr/bin/env python
"""Print the integration test modules not yet verified on every required flavor.

Reads tests/integration/VERIFIED.json (module -> {"flavors": [...], "date": "YYYY-MM-DD"}).
A module missing from the file counts as unverified on every flavor. Output, one line per
module: ``<module>: <missing flavors, comma separated>``; nothing but "all verified" when none.
Exit code 0 when every module is verified on every flavor, 1 otherwise (one summary line on
stderr), so CI and release checks cannot claim verification while modules are pending.
The same lines are kept in docs/VERIFICATION.md.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "tests" / "integration" / "VERIFIED.json"
INTEGRATION = ROOT / "tests" / "integration"
REQUIRED = ("mysql:8.4", "mariadb:11.8")


def modules() -> list[str]:
    return sorted(p.stem for p in INTEGRATION.glob("test_*.py"))


def unverified(ledger: dict | None = None) -> dict[str, list[str]]:
    if ledger is None:
        ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    out: dict[str, list[str]] = {}
    for name in modules():
        done = set((ledger.get(name) or {}).get("flavors", []))
        missing = [f for f in REQUIRED if f not in done]
        if missing:
            out[name] = missing
    return out


def render(pending: dict[str, list[str]]) -> str:
    if not pending:
        return "all verified"
    return chr(10).join(f"{name}: {', '.join(flavors)}" for name, flavors in pending.items())


def main() -> int:
    pending = unverified()
    print(render(pending))
    if pending:
        print(
            f"NOT VERIFIED: {len(pending)} integration module(s) lack a run on a required flavor",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
