"""Verify all Phase 0 fixtures are present and syntactically valid."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import tree_sitter_javascript as ts_javascript
import tree_sitter_typescript as ts_typescript
from tree_sitter import Language, Parser

REPO_ROOT = Path(__file__).resolve().parent.parent
VULNERABLE_DIR = REPO_ROOT / "fixtures" / "vulnerable"
SAFE_DIR = REPO_ROOT / "fixtures" / "safe"

PYTHON_FIXTURES = sorted(
    [*VULNERABLE_DIR.glob("*.py"), *SAFE_DIR.glob("*.py")]
)
JS_TS_FIXTURES = sorted(
    [
        *VULNERABLE_DIR.glob("*.js"),
        *VULNERABLE_DIR.glob("*.ts"),
        *SAFE_DIR.glob("*.js"),
        *SAFE_DIR.glob("*.ts"),
    ]
)


def test_fixtures_directories_populated() -> None:
    """Both vulnerable and safe fixture directories contain Python and JS/TS files."""
    assert len(list(VULNERABLE_DIR.glob("*.py"))) >= 6
    assert len(list(VULNERABLE_DIR.glob("*.js"))) + len(list(VULNERABLE_DIR.glob("*.ts"))) >= 6
    assert len(list(SAFE_DIR.glob("*.py"))) >= 5
    assert len(list(SAFE_DIR.glob("*.js"))) + len(list(SAFE_DIR.glob("*.ts"))) >= 5


@pytest.mark.parametrize(
    "fixture_path",
    PYTHON_FIXTURES,
    ids=lambda path: str(path.relative_to(REPO_ROOT)),
)
def test_python_fixtures_parse_cleanly(fixture_path: Path) -> None:
    """Every Python fixture parses cleanly with stdlib ast."""
    source = fixture_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(fixture_path))
    assert isinstance(tree, ast.Module)


@pytest.mark.parametrize(
    "fixture_path",
    JS_TS_FIXTURES,
    ids=lambda path: str(path.relative_to(REPO_ROOT)),
)
def test_js_ts_fixtures_parse_cleanly(fixture_path: Path) -> None:
    """Every JS/TS fixture parses cleanly with tree-sitter without syntax errors."""
    if fixture_path.suffix == ".js":
        language = Language(ts_javascript.language())
    else:
        language = Language(ts_typescript.language_typescript())

    parser = Parser(language)
    source_bytes = fixture_path.read_bytes()
    tree = parser.parse(source_bytes)
    assert not tree.root_node.has_error, f"Syntax error in {fixture_path}"
