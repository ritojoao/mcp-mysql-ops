"""Every source and test file compiles without warnings.

A regex written as a plain string ("mysql\\.user") compiles today but warns: SyntaxWarning on
Python 3.12+, DeprecationWarning before, and a future release makes it an error. Write such
patterns as raw strings.
"""

import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FILES = sorted([*(ROOT / "src").rglob("*.py"), *(ROOT / "tests").rglob("*.py")])


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_file_compiles_without_warnings(path: Path) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        compile(path.read_text(encoding="utf-8"), str(path), "exec")
