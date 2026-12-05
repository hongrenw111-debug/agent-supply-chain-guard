import ast
from pathlib import Path

PUBLIC = {"inventory", "analysis", "reporting", "cli"}


def find_violations(source: str) -> list[str]:
    tree = ast.parse(source)
    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("ascg."):
            parts = node.module.split(".")
            if len(parts) > 2 and parts[1] in PUBLIC:
                violations.append(f"deep import: {node.module}")
    return violations


def test_no_private_cross_module_imports() -> None:
    for path in Path("src/ascg").glob("*.py"):
        assert find_violations(path.read_text(encoding="utf-8")) == []


def test_negative_control_rejects_deep_import() -> None:
    assert find_violations("from ascg.analysis.private_rules import RULES")
