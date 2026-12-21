"""Guard: every integration module is in the verification ledger or the documented pending list."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "VERIFICATION.md"
LEDGER = ROOT / "tests" / "integration" / "VERIFIED.json"
KNOWN_FLAVORS = {
    "mysql:8.0",
    "mysql:8.4",
    "mariadb:10.6",
    "mariadb:10.11",
    "mariadb:11.4",
    "mariadb:11.8",
}


def _script():
    spec = importlib.util.spec_from_file_location(
        "verification_status", ROOT / "scripts" / "verification_status.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _doc_block() -> str:
    m = re.search(r"```text\n(.*?)```", DOC.read_text(encoding="utf-8"), re.S)
    assert m, "docs/VERIFICATION.md has no ```text block"
    return m.group(1).strip()


def test_every_integration_module_is_in_ledger_or_pending_list():
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    pending = {ln.split(":")[0] for ln in _doc_block().splitlines() if ":" in ln}
    modules = {p.stem for p in (ROOT / "tests" / "integration").glob("test_*.py")}
    unknown = modules - set(ledger) - pending
    assert not unknown, f"add to VERIFIED.json or docs/VERIFICATION.md: {sorted(unknown)}"
    assert set(ledger) <= modules, "VERIFIED.json names a module that does not exist"


def test_ledger_entries_have_flavors_and_date():
    for name, entry in json.loads(LEDGER.read_text(encoding="utf-8")).items():
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", entry["date"]), name
        assert set(entry["flavors"]) <= KNOWN_FLAVORS, name


def test_ledger_records_the_older_series_the_ci_matrix_covers():
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    for name, entry in ledger.items():
        for flavor in ("mysql:8.0", "mariadb:10.6", "mariadb:10.11", "mariadb:11.4"):
            assert flavor in entry["flavors"], f"{name} not recorded on {flavor}"


def test_doc_pending_block_matches_script_output():
    script = _script()
    assert _doc_block() == script.render(script.unverified())


def test_doc_lists_a_command_for_every_pending_module():
    text = DOC.read_text(encoding="utf-8")
    for name in _script().unverified():
        assert f"scripts/test-docker.sh -k {name}" in text
    assert "WITH_REPLICA=1" in text and "MIN_FREE_GB" in text


def test_script_exits_nonzero_while_modules_are_pending(capsys):
    script = _script()
    code = script.main()
    err = capsys.readouterr().err.strip()
    if script.unverified():
        assert code == 1
        assert err.startswith("NOT VERIFIED:") and "\n" not in err
    else:
        assert code == 0 and not err
