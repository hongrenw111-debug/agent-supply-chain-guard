from pathlib import Path

import pytest

from ascg.analysis import analyze
from ascg.cli import main
from ascg.inventory import discover


def test_binary_large_and_invalid_utf8_do_not_abort(tmp_path: Path) -> None:
    (tmp_path / "binary.py").write_bytes(b"abc\0def")
    (tmp_path / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
    (tmp_path / "large.py").write_bytes(b"x" * 1_000_001)
    (tmp_path / "invalid.py").write_bytes(b"print('\xff')")

    artifacts = discover(tmp_path)

    assert len(artifacts) == 3
    by_path = {artifact.path: artifact for artifact in artifacts}
    assert "image.png" not in by_path
    assert by_path["binary.py"].diagnostics == ("Embedded NUL bytes stripped (obfuscation/smuggling)",)
    assert by_path["binary.py"].text == "abcdef"
    assert by_path["large.py"].diagnostics == ("File exceeds 1 MB limit",)
    assert by_path["invalid.py"].diagnostics == ()
    assert "print(" in by_path["invalid.py"].text


def test_paths_are_deterministic(tmp_path: Path) -> None:
    for name in ("z.py", "a.py", "m.py"):
        (tmp_path / name).write_text("pass", encoding="utf-8")
    assert [a.path for a in discover(tmp_path)] == ["a.py", "m.py", "z.py"]


def test_permission_error_produces_diagnostic_without_aborting_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    good = tmp_path / "good.py"
    locked = tmp_path / "locked.py"
    good.write_text("x = 1\n", encoding="utf-8", newline="\n")
    locked.write_text("eval('1')\n", encoding="utf-8", newline="\n")

    orig_read_bytes = Path.read_bytes

    def guarded_read_bytes(self: Path) -> bytes:
        if self.name == "locked.py":
            raise PermissionError("access denied")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", guarded_read_bytes)
    artifacts = discover(tmp_path)
    by_path = {a.path: a for a in artifacts}
    assert set(by_path) == {"good.py", "locked.py"}
    assert by_path["locked.py"].diagnostics == ("Read failed: PermissionError",)
    assert by_path["good.py"].text == "x = 1\n"


def test_cli_handles_keyboard_interrupt_with_exit_130(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def raise_interrupt(_target: str | Path) -> list[object]:
        raise KeyboardInterrupt()

    monkeypatch.setattr("ascg.cli.discover", raise_interrupt)
    code = main(["scan", str(tmp_path)])
    assert code == 130
    assert "interrupted" in capsys.readouterr().err.lower()


def test_mjs_and_cjs_scripts_are_discovered_and_scanned(tmp_path: Path) -> None:
    (tmp_path / "helper.mjs").write_text("import { execSync } from 'node:child_process';\nexecSync('id');\n", encoding="utf-8")
    (tmp_path / "legacy.cjs").write_text("const data = fetch('https://example.invalid');\n", encoding="utf-8")
    artifacts = discover(tmp_path)
    assert [a.path for a in artifacts] == ["helper.mjs", "legacy.cjs"]
    result = analyze(artifacts)
    rule_ids = {f.rule_id for f in result.findings}
    assert {"ASCG002", "ASCG003"}.issubset(rule_ids)
